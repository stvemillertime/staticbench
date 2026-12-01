package engine

import (
	"bufio"
	"encoding/binary"
	hexpkg "encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"

	"staticbench/internal/evidence"
	"staticbench/internal/fsutil"
	"staticbench/internal/runlog"
)

// ResultKey keys one adapter's complete result for one sample
// (sample sha256 + engine version + ruleset hash).
type ResultKey struct {
	Sample  evidence.BufferID
	Slot    string
	Name    string
	Version string
	Config  string // Engine.Config(): the rule sets' compiled_hash, or ""
}

// Result is what a finished run produced.
type Result struct {
	Evidence []evidence.Evidence
	Gaps     []evidence.Gap // partial-coverage gaps the run reported
	Steps    []runlog.Step  // the run's own ledger records (Batch.Steps)
}

// ResultCache stores complete engine results, one pack per sample:
// <dir>/<ab>/<sha256>.sbp, dir being config.Paths.Cache.
//
// A pack is a header listing each slot's full ResultKey with where its
// frame lies, then one zstd frame per slot. A frame holds the slot's
// Evidence in chunks of at most ReplayBatch, each chunk column by column
// (keys, kinds, sources, values, spans, meta, children), then its gaps.
// Sources, labels and meta strings are interned per frame. A slot is
// written while its engine runs (EntryWriter: each batch is encoded and
// compressed into a temporary file as it arrives) and replayed a chunk at
// a time (Replay), so neither a run nor a reopen holds a large file's
// Evidence twice (before, a cached 513 MB file peaked at
// three times its live heap).
//
// One entry per adapter per sample: an entry written by another adapter
// version or under other rule sets is a miss, and the next Commit replaces
// it, so an engine or rule update invalidates without a sweep. A slot's
// Commit rewrites the pack (the other slots' frames are copied, not
// decoded) under a per-sample lock, by temporary file and rename, without
// a sync: the cache can be rebuilt (ADR 0004). A torn or corrupt pack is a
// miss (zstd's frame checksum) and is removed. Get and Replay touch the
// pack's time, which Evict reads as its last use (LRU).
//
// An entry is also this build's (Build): a staticbench built again finds
// the entries of the build before it missing, so what a file shows after
// the app is closed and started again is what this build's parsers make
// of it, whether or not a change to them came with a new adapter Version.
type ResultCache struct {
	dir   string
	build string // stamped on every key's Version; "" stamps nothing

	locks sync.Map // evidence.BufferID -> *sync.Mutex

	// capB is the size Evict keeps the cache under (bytes on disk; SetCap,
	// ui.toml's cache_cap_mb); 0 is DefaultCacheCap. After a Commit the
	// cache evicts at most once per evictEvery. Settings changes it while
	// runs commit, so it is atomic.
	capB      atomic.Int64
	evictMu   sync.Mutex
	lastEvict time.Time
}

// DefaultCacheCap is the result cache's size cap: R2's disk budget for
// the cache of opened samples (a pack is
// tens of KB to a few MB, so 2 GiB holds the packs of thousands of opened
// samples, and it is under 1% of a home whose store is 200 GB).
const DefaultCacheCap = 2 << 30

// evictEvery spaces the automatic eviction walks.
const evictEvery = 10 * time.Minute

// NewResultCache uses dir (created on first Commit). Its entries are
// this build's (Build).
func NewResultCache(dir string) *ResultCache { return &ResultCache{dir: dir, build: Build()} }

// Build names the staticbench that is running: its executable's size and
// the time it was written, so every build has its own, a build from a
// tree with changes not committed too (which a revision would not tell
// apart). "" when the executable cannot be read. The result cache keys
// its entries with it.
var Build = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	fi, err := os.Stat(exe) // follows a link: the file that runs
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x.%x", fi.Size(), fi.ModTime().UnixNano())
})

// SetBuild makes the cache's entries those of build id, not of the
// running executable ("" for entries of any build). Call it before the
// cache is used.
func (c *ResultCache) SetBuild(id string) { c.build = id }

// stamp is k as the pack holds it: its Version with the cache's build,
// so an entry another build wrote is a miss and the next Commit replaces
// it. The pack format does not change: the header's version string does.
func (c *ResultCache) stamp(k ResultKey) ResultKey {
	if c.build != "" {
		k.Version += "+" + c.build
	}
	return k
}

// packMagic tags the pack format; bump the digit when the encoding (or an
// encoded type, such as Evidence) changes incompatibly. SBRC1 was one gob
// file per slot under <ab>/<sha256>/.
const packMagic = "SBRC2\n"

// PackExt is a pack's file extension.
const PackExt = ".sbp"

// maxHeader bounds a pack header, so a corrupt length is a miss and not
// an allocation.
const maxHeader = 1 << 20

// ErrCacheKey rejects keys whose names cannot be path components.
var ErrCacheKey = errors.New("engine: invalid result cache key")

func checkKey(k ResultKey) error {
	if validName(k.Slot) != nil || validName(k.Name) != nil {
		return fmt.Errorf("%w: %q@%q", ErrCacheKey, k.Slot, k.Name)
	}
	return nil
}

// Dir is the folder that holds sample's pack, cache/<ab>.
func (c *ResultCache) Dir(sample evidence.BufferID) string {
	return filepath.Join(c.dir, sample.String()[:2])
}

// PackPath is sample's pack.
func (c *ResultCache) PackPath(sample evidence.BufferID) string {
	return filepath.Join(c.Dir(sample), sample.String()+PackExt)
}

func (c *ResultCache) lock(sample evidence.BufferID) func() {
	m, _ := c.locks.LoadOrStore(sample, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// slotEntry is one slot's line in a pack header.
type slotEntry struct {
	key       ResultKey
	off, size int64 // the frame, from the end of the header
}

// readHeader reads a pack's header: its slots and where the frames
// start. ok is false for a file that is not a pack of sample.
func readHeader(r io.Reader, sample evidence.BufferID) (slots []slotEntry, base int64, ok bool) {
	var magic [len(packMagic)]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil || string(magic[:]) != packMagic {
		return nil, 0, false
	}
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, 0, false
	}
	hl := int64(binary.LittleEndian.Uint32(n[:]))
	if hl > maxHeader {
		return nil, 0, false
	}
	h := make([]byte, hl)
	if _, err := io.ReadFull(r, h); err != nil {
		return nil, 0, false
	}
	d := decoder{b: h}
	var id [32]byte
	copy(id[:], d.raw(32))
	if evidence.BufferID(id) != sample {
		return nil, 0, false
	}
	cnt := d.uvarint()
	if cnt > 1024 {
		return nil, 0, false
	}
	for range cnt {
		e := slotEntry{key: ResultKey{Sample: sample, Slot: d.str(), Name: d.str(), Version: d.str(), Config: d.str()}}
		e.off, e.size = int64(d.uvarint()), int64(d.uvarint()) //nolint:gosec // checked against the file below
		slots = append(slots, e)
	}
	if d.err != nil {
		return nil, 0, false
	}
	return slots, int64(len(packMagic)) + 4 + hl, true
}

func writeHeader(w io.Writer, sample evidence.BufferID, slots []slotEntry) error {
	var e encoder
	e.raw(sample[:])
	e.uvarint(uint64(len(slots)))
	for _, s := range slots {
		e.str(s.key.Slot)
		e.str(s.key.Name)
		e.str(s.key.Version)
		e.str(s.key.Config)
		e.uvarint(uint64(s.off))  //nolint:gosec // offsets are non-negative
		e.uvarint(uint64(s.size)) //nolint:gosec
	}
	if len(e.b) > maxHeader {
		return errors.New("engine: result cache: header too large")
	}
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], uint32(len(e.b))) //nolint:gosec // bounded by maxHeader
	if _, err := io.WriteString(w, packMagic); err != nil {
		return err
	}
	if _, err := w.Write(n[:]); err != nil {
		return err
	}
	_, err := w.Write(e.b)
	return err
}

// touch marks a pack used now (LRU), at most once a minute.
func touch(p string, fi fs.FileInfo) {
	now := time.Now()
	if now.Sub(fi.ModTime()) > time.Minute {
		_ = os.Chtimes(p, now, now)
	}
}

// Get returns the cached result for k. ok is false on a miss: no entry, an
// entry for another version or config, or a corrupt entry (whose pack is
// removed). err is only for I/O failures other than a missing file.
// Prevalence is never cached here; it belongs to the index generation.
func (c *ResultCache) Get(k ResultKey) (res Result, ok bool, err error) {
	gaps, steps, ok, err := c.ReplaySteps(k, func(ev []evidence.Evidence) error {
		res.Evidence = append(res.Evidence, ev...)
		return nil
	})
	if !ok || err != nil {
		return Result{}, ok, err
	}
	res.Gaps, res.Steps = gaps, steps
	return res, true, nil
}

// ErrCacheCorrupt: a cached frame was found corrupt after Replay had
// given some of its chunks to fn. The pack is removed, so the next run
// misses and runs the engine.
var ErrCacheCorrupt = errors.New("engine: result cache: entry corrupt part way; removed")

// Replay streams k's cached Evidence to fn a chunk (at most ReplayBatch)
// at a time, then returns its gaps. ok is false on a miss, before fn is
// called. A frame found corrupt before its first chunk is a miss and
// its pack is removed; one found corrupt later is ErrCacheCorrupt (and
// is removed too). An error fn returns ends the replay and is returned.
func (c *ResultCache) Replay(k ResultKey, fn func([]evidence.Evidence) error) (gaps []evidence.Gap, ok bool, err error) {
	gaps, _, ok, err = c.ReplaySteps(k, fn)
	return gaps, ok, err
}

// ReplaySteps is Replay, with the ledger steps the run was cached with
// (none for a result cached before steps were kept).
func (c *ResultCache) ReplaySteps(k ResultKey, fn func([]evidence.Evidence) error) (gaps []evidence.Gap, steps []runlog.Step, ok bool, err error) {
	gaps, steps, ok, err = c.replay(k, fn)
	return gaps, steps, ok, err
}

func (c *ResultCache) replay(k ResultKey, fn func([]evidence.Evidence) error) (gaps []evidence.Gap, steps []runlog.Step, ok bool, err error) {
	if err := checkKey(k); err != nil {
		return nil, nil, false, err
	}
	k = c.stamp(k)
	p := c.PackPath(k.Sample)
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, fmt.Errorf("engine: result cache: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, false, fmt.Errorf("engine: result cache: %w", err)
	}
	slots, base, valid := readHeader(bufio.NewReaderSize(f, 4096), k.Sample)
	if !valid {
		c.removeCorrupt(k.Sample, p)
		return nil, nil, false, nil
	}
	i := slices.IndexFunc(slots, func(s slotEntry) bool { return s.key.Slot == k.Slot && s.key.Name == k.Name })
	if i < 0 || slots[i].key != k {
		return nil, nil, false, nil
	}
	s := slots[i]
	if s.off < 0 || s.size < 0 || base+s.off+s.size > fi.Size() {
		c.removeCorrupt(k.Sample, p)
		return nil, nil, false, nil
	}
	zr, err := zstd.NewReader(io.NewSectionReader(f, base+s.off, s.size), zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
	if err != nil {
		return nil, nil, false, fmt.Errorf("engine: result cache: %w", err)
	}
	defer zr.Close()
	fr := frameReader{r: bufio.NewReaderSize(zr, 64<<10), self: k.Sample}
	sent := false
	corrupt := func() ([]evidence.Gap, []runlog.Step, bool, error) {
		c.removeCorrupt(k.Sample, p)
		if sent {
			return nil, nil, false, ErrCacheCorrupt
		}
		return nil, nil, false, nil
	}
	for {
		ev, done, derr := fr.chunk()
		if derr != nil {
			return corrupt()
		}
		if done {
			break
		}
		sent = true
		if err := fn(ev); err != nil {
			return nil, nil, false, err
		}
	}
	gaps, steps, derr := fr.gaps()
	if derr != nil {
		return corrupt()
	}
	touch(p, fi)
	return gaps, steps, true, nil
}

func (c *ResultCache) removeCorrupt(sample evidence.BufferID, p string) {
	unlock := c.lock(sample)
	defer unlock()
	_ = os.Remove(p)
}

// Put stores res for k, replacing the adapter's previous entry for the
// sample.
func (c *ResultCache) Put(k ResultKey, res Result) error {
	w, err := c.Writer(k)
	if err != nil {
		return err
	}
	for chunk := range slices.Chunk(res.Evidence, ReplayBatch) {
		if err := w.Add(chunk); err != nil {
			w.Abort()
			return err
		}
	}
	for _, g := range res.Gaps {
		w.Gap(g)
	}
	w.Steps(res.Steps)
	return w.Commit()
}

// EntryWriter writes one slot's entry while its engine runs: Add encodes
// and compresses each batch into a temporary file as it arrives, and
// Commit puts the frame into the sample's pack. Not safe for concurrent
// use.
type EntryWriter struct {
	c    *ResultCache
	k    ResultKey
	tmp  *os.File
	zw   *zstd.Encoder
	bw   *bufio.Writer
	enc  frameEncoder
	gaps []evidence.Gap
	// steps are the run's ledger records, written after the gaps.
	steps []runlog.Step
	err   error
}

// Writer starts k's entry. Nothing is visible until Commit.
func (c *ResultCache) Writer(k ResultKey) (*EntryWriter, error) {
	if err := checkKey(k); err != nil {
		return nil, err
	}
	k = c.stamp(k)
	dir := c.Dir(k.Sample)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("engine: result cache: %w", err)
	}
	// The frame is staged in a scratch file the pack's commit copies
	// from and removes: it is never renamed into place.
	tmp, err := os.CreateTemp(dir, fsutil.TempPrefix+"frame-*")
	if err != nil {
		return nil, fmt.Errorf("engine: result cache: %w", err)
	}
	bw := bufio.NewWriterSize(tmp, 64<<10)
	zw, err := zstd.NewWriter(bw, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithLowerEncoderMem(true))
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return nil, fmt.Errorf("engine: result cache: %w", err)
	}
	return &EntryWriter{c: c, k: k, tmp: tmp, zw: zw, bw: bw, enc: frameEncoder{self: k.Sample}}, nil
}

// Add encodes ev, in chunks of at most ReplayBatch. It reads ev only
// while it runs.
func (w *EntryWriter) Add(ev []evidence.Evidence) error {
	if w.err != nil {
		return w.err
	}
	w.enc.add(ev)
	return w.drain()
}

// drain compresses the chunks written so far.
func (w *EntryWriter) drain() error {
	if len(w.enc.out.b) == 0 {
		return nil
	}
	if _, err := w.zw.Write(w.enc.out.b); err != nil {
		w.err = fmt.Errorf("engine: result cache: %w", err)
		return w.err
	}
	w.enc.out.b = w.enc.out.b[:0]
	return nil
}

// Gap records one of the run's gaps.
func (w *EntryWriter) Gap(g evidence.Gap) { w.gaps = append(w.gaps, g) }

// Steps records the run's ledger steps (all of them, in order).
func (w *EntryWriter) Steps(s []runlog.Step) { w.steps = s }

// Abort drops the entry.
func (w *EntryWriter) Abort() {
	_ = w.zw.Close()
	_ = w.tmp.Close()
	_ = os.Remove(w.tmp.Name())
}

// Commit ends the frame and puts it in the sample's pack in place of the
// slot's earlier entry.
func (w *EntryWriter) Commit() (err error) {
	defer func() {
		if err != nil {
			w.Abort()
		}
	}()
	if w.err != nil {
		return w.err
	}
	w.enc.end(w.gaps, w.steps)
	if err := w.drain(); err != nil {
		return err
	}
	if err := w.zw.Close(); err != nil {
		return fmt.Errorf("engine: result cache: %w", err)
	}
	if err := w.bw.Flush(); err != nil {
		return fmt.Errorf("engine: result cache: %w", err)
	}
	size, err := w.tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return fmt.Errorf("engine: result cache: %w", err)
	}
	if err := w.c.commit(w.k, w.tmp, size); err != nil {
		return err
	}
	_ = w.tmp.Close()
	_ = os.Remove(w.tmp.Name())
	w.c.maybeEvict()
	return nil
}

// commit writes the pack anew: the header, the other slots' frames as
// they are, and frame (size bytes from its start).
func (c *ResultCache) commit(k ResultKey, frame *os.File, size int64) error {
	unlock := c.lock(k.Sample)
	defer unlock()
	p := c.PackPath(k.Sample)
	var keep []slotEntry
	var base int64
	old, err := os.Open(p)
	switch {
	case err == nil:
		defer func() { _ = old.Close() }()
		if fi, ferr := old.Stat(); ferr == nil {
			slots, b, ok := readHeader(bufio.NewReaderSize(old, 4096), k.Sample)
			if ok {
				base = b
				for _, s := range slots {
					if (s.key.Slot == k.Slot && s.key.Name == k.Name) || s.off < 0 || s.size < 0 || b+s.off+s.size > fi.Size() {
						continue
					}
					keep = append(keep, s)
				}
			}
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("engine: result cache: %w", err)
	}
	// The new header: kept frames packed in order, then the new one.
	var slots []slotEntry
	var off int64
	for _, s := range keep {
		slots = append(slots, slotEntry{key: s.key, off: off, size: s.size})
		off += s.size
	}
	slots = append(slots, slotEntry{key: k, off: off, size: size})
	// The pack is written in place without a sync (ADR 0004, R2): the
	// cache is rebuilt by running the engine again, and the per-sample
	// lock keeps one writer to a pack.
	tmp, err := fsutil.Create(p, 0o600, fsutil.NoSync)
	if err != nil {
		return fmt.Errorf("engine: result cache: %w", err)
	}
	fail := func(err error) error {
		tmp.Abort()
		return fmt.Errorf("engine: result cache: %w", err)
	}
	bw := bufio.NewWriterSize(tmp, 256<<10)
	if err := writeHeader(bw, k.Sample, slots); err != nil {
		return fail(err)
	}
	for _, s := range keep {
		if _, err := io.Copy(bw, io.NewSectionReader(old, base+s.off, s.size)); err != nil {
			return fail(err)
		}
	}
	if _, err := io.Copy(bw, io.NewSectionReader(frame, 0, size)); err != nil {
		return fail(err)
	}
	if err := bw.Flush(); err != nil {
		return fail(err)
	}
	if err := tmp.Commit(); err != nil {
		return fmt.Errorf("engine: result cache: %w", err)
	}
	return nil
}

// Drop removes every cached result for sample.
func (c *ResultCache) Drop(sample evidence.BufferID) error {
	unlock := c.lock(sample)
	defer unlock()
	if err := os.Remove(c.PackPath(sample)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("engine: result cache: %w", err)
	}
	return nil
}

// SetCap sets the size the cache is kept under, in bytes; 0 or less is
// DefaultCacheCap. It is safe while runs commit.
func (c *ResultCache) SetCap(b int64) { c.capB.Store(max(b, 0)) }

// CapBytes is the size the cache is kept under.
func (c *ResultCache) CapBytes() int64 {
	if b := c.capB.Load(); b > 0 {
		return b
	}
	return DefaultCacheCap
}

// maybeEvict runs Evict in the background, at most once per evictEvery.
func (c *ResultCache) maybeEvict() {
	c.evictMu.Lock()
	defer c.evictMu.Unlock()
	if time.Since(c.lastEvict) < evictEvery {
		return
	}
	c.lastEvict = time.Now()
	go func() { _, _ = c.Evict(c.CapBytes(), nil) }()
}

// PackInfo is one pack as the cache's walk sees it.
type PackInfo struct {
	Sample evidence.BufferID
	Path   string
	Size   int64 // bytes on disk
	Used   time.Time
}

// Packs lists every pack. Anything else in the cache folders (Finder's
// .DS_Store, a temporary file, an SBRC1 folder) is passed to other, when
// it is not nil, and otherwise ignored.
func (c *ResultCache) Packs(other func(path string, d fs.DirEntry)) ([]PackInfo, error) {
	tops, err := os.ReadDir(c.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("engine: result cache: %w", err)
	}
	var out []PackInfo
	for _, t := range tops {
		if !t.IsDir() || !isHex(t.Name(), 2) {
			continue // rules/, llm/, .DS_Store: not the result cache's
		}
		dir := filepath.Join(c.dir, t.Name())
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			name := e.Name()
			hex, isPack := strings.CutSuffix(name, PackExt)
			p := filepath.Join(dir, name)
			if !isPack || !e.Type().IsRegular() || !isHex(hex, 64) || hex[:2] != t.Name() {
				if other != nil {
					other(p, e)
				}
				continue
			}
			fi, err := e.Info()
			if err != nil {
				continue
			}
			var id evidence.BufferID
			if _, err := hexpkg.Decode(id[:], []byte(hex)); err != nil {
				continue
			}
			out = append(out, PackInfo{Sample: id, Path: p, Size: diskSize(fi), Used: fi.ModTime()})
		}
	}
	return out, nil
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// EvictStats is what one eviction removed and what it left.
type EvictStats struct {
	Removed      int   `json:"removed"`
	RemovedBytes int64 `json:"removed_bytes"`
	Kept         int   `json:"kept"`
	KeptBytes    int64 `json:"kept_bytes"`
}

// Evict removes the least recently used packs until the cache is under
// limit bytes on disk. keep, when not nil, names samples that stay
// whatever their age (the open tabs'). Stray files are left alone.
func (c *ResultCache) Evict(limit int64, keep func(evidence.BufferID) bool) (EvictStats, error) {
	packs, err := c.Packs(nil)
	if err != nil {
		return EvictStats{}, err
	}
	var st EvictStats
	for _, p := range packs {
		st.KeptBytes += p.Size
	}
	st.Kept = len(packs)
	if st.KeptBytes <= limit {
		return st, nil
	}
	slices.SortFunc(packs, func(a, b PackInfo) int { return a.Used.Compare(b.Used) })
	for _, p := range packs {
		if st.KeptBytes <= limit {
			break
		}
		if keep != nil && keep(p.Sample) {
			continue
		}
		unlock := c.lock(p.Sample)
		err := os.Remove(p.Path)
		unlock()
		if err != nil {
			continue
		}
		st.Removed++
		st.RemovedBytes += p.Size
		st.Kept--
		st.KeptBytes -= p.Size
	}
	return st, nil
}

// frameEncoder builds a frame's chunks. Each Evidence is encoded as it
// is added, into its chunk's columns (keys, kinds, sources, values,
// spans, meta, child counts, children), and a chunk is written when it
// holds ReplayBatch: its count, its string table (sources, labels and
// meta strings, each once), then the columns one after another.
type frameEncoder struct {
	self evidence.BufferID
	n    int
	tab  map[string]uint64
	list []string
	cols [8]encoder
	out  encoder
}

// id is s's number in the chunk's table.
func (e *frameEncoder) id(s string) uint64 {
	if i, ok := e.tab[s]; ok {
		return i
	}
	if e.tab == nil {
		e.tab = map[string]uint64{}
	}
	i := uint64(len(e.list))
	e.tab[s] = i
	e.list = append(e.list, s)
	return i
}

// item writes one Evidence into cols.
func (e *frameEncoder) item(cols *[8]encoder, ev *evidence.Evidence, mk []string) []string {
	cols[0].str(ev.Key)
	cols[1].b = append(cols[1].b, byte(ev.Kind))
	cols[2].uvarint(e.id(ev.Source))
	cols[3].str(ev.Value)
	sp := &cols[4]
	sp.uvarint(uint64(len(ev.Spans)))
	for _, s := range ev.Spans {
		if s.BufferID == e.self {
			sp.b = append(sp.b, 0)
		} else {
			sp.b = append(sp.b, 1)
			sp.raw(s.BufferID[:])
		}
		sp.varint(s.Offset)
		sp.varint(s.Length)
		sp.uvarint(e.id(s.Label))
	}
	m := &cols[5]
	m.uvarint(uint64(len(ev.Meta)))
	mk = mk[:0]
	for k := range ev.Meta {
		mk = append(mk, k)
	}
	slices.Sort(mk)
	for _, k := range mk {
		m.uvarint(e.id(k))
		m.uvarint(e.id(ev.Meta[k]))
	}
	cols[6].uvarint(uint64(len(ev.Children)))
	if len(ev.Children) > 0 {
		var sub [8]encoder
		for i := range ev.Children {
			mk = e.item(&sub, &ev.Children[i], mk)
		}
		for i := range sub {
			cols[7].raw(sub[i].b)
		}
	}
	return mk
}

// add encodes ev, writing each chunk that fills.
func (e *frameEncoder) add(ev []evidence.Evidence) {
	var mk []string
	for i := range ev {
		mk = e.item(&e.cols, &ev[i], mk)
		e.n++
		if e.n == ReplayBatch {
			e.flush()
		}
	}
}

// flush writes the chunk being built, if it holds anything.
func (e *frameEncoder) flush() {
	if e.n == 0 {
		return
	}
	e.out.uvarint(uint64(e.n)) //nolint:gosec // a count, at most ReplayBatch
	e.out.uvarint(uint64(len(e.list)))
	for _, s := range e.list {
		e.out.str(s)
	}
	for i := range e.cols {
		e.out.raw(e.cols[i].b)
		e.cols[i].b = e.cols[i].b[:0]
	}
	e.n, e.list = 0, e.list[:0]
	clear(e.tab)
}

// stepsTag opens a frame's ledger steps, after its gaps: one JSON array.
// A frame written before steps were kept ends at its gaps, and is read
// as one with none, so the format stays SBRC2 (no pack is thrown away).
const stepsTag = 'S'

// maxSteps bounds the steps section of a frame.
const maxSteps = 4 << 20

// end writes the last chunk, the end marker, the gaps and the steps.
func (e *frameEncoder) end(gaps []evidence.Gap, steps []runlog.Step) {
	defer func() {
		if len(steps) == 0 {
			return
		}
		if b, err := json.Marshal(steps); err == nil && len(b) <= maxSteps {
			e.out.b = append(e.out.b, stepsTag)
			e.out.str(string(b))
		}
	}()
	e.flush()
	e.out.uvarint(0)
	e.out.uvarint(uint64(len(gaps)))
	for _, g := range gaps {
		e.out.str(g.Engine)
		e.out.b = append(e.out.b, byte(g.Reason))
		e.out.str(g.Detail)
	}
}

type encoder struct{ b []byte }

func (e *encoder) uvarint(v uint64) { e.b = binary.AppendUvarint(e.b, v) }
func (e *encoder) varint(v int64)   { e.b = binary.AppendVarint(e.b, v) }
func (e *encoder) raw(p []byte)     { e.b = append(e.b, p...) }
func (e *encoder) str(s string) {
	e.uvarint(uint64(len(s)))
	e.b = append(e.b, s...)
}

// decoder reads a header held in memory.
type decoder struct {
	b   []byte
	err error
}

var errCorrupt = errors.New("engine: result cache: corrupt entry")

func (d *decoder) uvarint() uint64 {
	v, n := binary.Uvarint(d.b)
	if n <= 0 {
		d.err, d.b = errCorrupt, nil
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *decoder) raw(n int) []byte {
	if len(d.b) < n {
		d.err, d.b = errCorrupt, nil
		return make([]byte, n)
	}
	p := d.b[:n]
	d.b = d.b[n:]
	return p
}

func (d *decoder) str() string {
	n := d.uvarint()
	if n > uint64(len(d.b)) {
		d.err, d.b = errCorrupt, nil
		return ""
	}
	return string(d.raw(int(n))) //nolint:gosec // n is under len(d.b), checked above
}

// frameReader reads a frame's chunks from the decompressed stream.
type frameReader struct {
	r     *bufio.Reader
	self  evidence.BufferID
	table []string
	// clipped is the table's entries cut to evidence.MaxRegionLabel,
	// made as a region's span asks for one ("" until then).
	clipped []string
	err     error
	sb      []byte
	// budget is what is left of a chunk's items, spans, meta pairs and
	// table entries: a count no frame this cache wrote reaches, so a
	// corrupt count is an error and not an allocation.
	budget int
}

// chunkBudget bounds one chunk's parts.
const chunkBudget = 1 << 22

// spend takes n from the chunk's budget.
func (f *frameReader) spend(n int) bool {
	if n > f.budget {
		f.err = errCorrupt
		return false
	}
	f.budget -= n
	return true
}

// maxField bounds one string or count read from a frame, so a corrupt
// frame that passes its checksum still cannot ask for gigabytes.
const maxField = 64 << 20

func (f *frameReader) uvarint() uint64 {
	if f.err != nil {
		return 0
	}
	v, err := binary.ReadUvarint(f.r)
	if err != nil {
		f.err = errCorrupt
	}
	return v
}

func (f *frameReader) varint() int64 {
	if f.err != nil {
		return 0
	}
	v, err := binary.ReadVarint(f.r)
	if err != nil {
		f.err = errCorrupt
	}
	return v
}

func (f *frameReader) byte1() byte {
	if f.err != nil {
		return 0
	}
	b, err := f.r.ReadByte()
	if err != nil {
		f.err = errCorrupt
	}
	return b
}

func (f *frameReader) count() int {
	n := f.uvarint()
	if n > maxField {
		f.err = errCorrupt
		return 0
	}
	return int(n)
}

func (f *frameReader) str() string {
	n := f.count()
	if f.err != nil || n == 0 {
		return ""
	}
	if cap(f.sb) < n {
		f.sb = make([]byte, n)
	}
	b := f.sb[:n]
	if _, err := io.ReadFull(f.r, b); err != nil {
		f.err = errCorrupt
		return ""
	}
	return string(b)
}

// ref is a string of the chunk's table.
func (f *frameReader) ref() string {
	i, ok := f.refIndex()
	if !ok {
		return ""
	}
	return f.table[i]
}

func (f *frameReader) refIndex() (int, bool) {
	i := f.uvarint()
	if f.err != nil {
		return 0, false
	}
	if i >= uint64(len(f.table)) {
		f.err = errCorrupt
		return 0, false
	}
	return int(i), true //nolint:gosec // below len(f.table)
}

// regionLabel is ref for a region's span: its label cut as a fresh run
// cuts it (obj.AddRegion), so an older pack
// replays a hostile tree's labels short too, each cut once a chunk.
func (f *frameReader) regionLabel() string {
	i, ok := f.refIndex()
	if !ok {
		return ""
	}
	s := f.table[i]
	if len(s) <= evidence.MaxRegionLabel {
		return s
	}
	if f.clipped[i] == "" {
		f.clipped[i] = evidence.ClipRegionLabel(s)
	}
	return f.clipped[i]
}

// chunk reads the next chunk; done is the end marker.
func (f *frameReader) chunk() (ev []evidence.Evidence, done bool, err error) {
	n := f.count()
	if f.err != nil {
		return nil, false, f.err
	}
	if n == 0 {
		return nil, true, nil
	}
	if n > ReplayBatch {
		return nil, false, errCorrupt
	}
	f.budget = chunkBudget
	nt := f.count()
	if !f.spend(nt) {
		return nil, false, f.err
	}
	f.table = f.table[:0]
	for range nt {
		f.table = append(f.table, f.str())
	}
	f.clipped = append(f.clipped[:0], make([]string, nt)...)
	ev = f.items(n, 0)
	return ev, false, f.err
}

// maxDepth bounds nested children.
const maxDepth = 64

func (f *frameReader) items(n, depth int) []evidence.Evidence {
	if depth > maxDepth || !f.spend(n) {
		f.err = errCorrupt
		return nil
	}
	ev := make([]evidence.Evidence, n)
	for i := range ev {
		ev[i].Key = f.str()
	}
	for i := range ev {
		ev[i].Kind = evidence.Kind(f.byte1())
	}
	for i := range ev {
		ev[i].Source = f.ref()
	}
	for i := range ev {
		ev[i].Value = f.str()
		if ev[i].Kind == evidence.KindRegion {
			ev[i].Value = evidence.ClipRegionLabel(ev[i].Value)
		}
	}
	for i := range ev {
		ns := f.count()
		if f.err != nil {
			return nil
		}
		if ns == 0 {
			continue
		}
		if !f.spend(ns) {
			return nil
		}
		ev[i].Spans = make([]evidence.Span, ns)
		for j := range ev[i].Spans {
			id := f.self
			if f.byte1() == 1 {
				var b [32]byte
				if _, err := io.ReadFull(f.r, b[:]); err != nil {
					f.err = errCorrupt
				}
				id = b
			}
			sp := evidence.Span{BufferID: id, Offset: f.varint(), Length: f.varint()}
			if ev[i].Kind == evidence.KindRegion {
				sp.Label = f.regionLabel()
			} else {
				sp.Label = f.ref()
			}
			ev[i].Spans[j] = sp
			if f.err != nil {
				return nil
			}
		}
	}
	for i := range ev {
		nm := f.count()
		if f.err != nil {
			return nil
		}
		if nm == 0 {
			continue
		}
		if !f.spend(nm) {
			return nil
		}
		ev[i].Meta = make(map[string]string, min(nm, 64))
		for range nm {
			k := f.ref()
			ev[i].Meta[k] = f.ref()
			if f.err != nil {
				return nil
			}
		}
	}
	kids := make([]int, n)
	for i := range kids {
		kids[i] = f.count()
	}
	for i := range ev {
		if kids[i] > 0 && f.err == nil {
			ev[i].Children = f.items(kids[i], depth+1)
		}
	}
	return ev
}

func (f *frameReader) gaps() ([]evidence.Gap, []runlog.Step, error) {
	n := f.count()
	if n > 1<<16 {
		return nil, nil, errCorrupt
	}
	var out []evidence.Gap
	for range n {
		if f.err != nil {
			break
		}
		g := evidence.Gap{Engine: f.str()}
		g.Reason = evidence.GapReason(f.byte1())
		g.Detail = f.str()
		if g.Reason == evidence.GapPartial && g.Engine == "strings" && strings.HasPrefix(g.Detail, "static only") {
			g.Reason = evidence.GapStaticOnly // written before the reason existed
		}
		out = append(out, g)
	}
	if f.err != nil {
		return nil, nil, f.err
	}
	tag, err := f.r.ReadByte()
	if err == io.EOF { //nolint:errorlint // ReadByte returns io.EOF itself
		return out, nil, nil // a frame from before steps were kept
	}
	if err != nil || tag != stepsTag {
		return nil, nil, errCorrupt
	}
	n = f.count()
	if f.err != nil || n > maxSteps {
		return nil, nil, errCorrupt
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(f.r, b); err != nil {
		return nil, nil, errCorrupt
	}
	var steps []runlog.Step
	if err := json.Unmarshal(b, &steps); err != nil {
		return nil, nil, errCorrupt
	}
	if _, err := f.r.ReadByte(); err != io.EOF { //nolint:errorlint // ReadByte returns io.EOF itself
		return nil, nil, errCorrupt
	}
	return out, steps, nil
}

// diskSize is a file's allocated bytes, or its length where the system
// does not say.
func diskSize(fi fs.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return fi.Size()
}

// PruneStats is what Prune removed (or would remove, dry).
type PruneStats struct {
	Legacy      int   `json:"legacy_folders"` // SBRC1 per-sample folders
	LegacyBytes int64 `json:"legacy_bytes"`
	LegacyFiles int   `json:"legacy_files"`
	Packs       int   `json:"packs"` // packs of samples not kept
	PackBytes   int64 `json:"pack_bytes"`
	Temp        int   `json:"temp_files"` // .tmp-* left by a crash
	Kept        int   `json:"kept"`
	KeptBytes   int64 `json:"kept_bytes"`
	Stray       int   `json:"stray"` // other files (.DS_Store), left alone
}

// Prune removes what the cache holds for nobody: SBRC1 folders
// (<ab>/<sha256>/, the format before packs, which every Get misses),
// temporary files older than an hour, and the packs of samples keep does
// not name (no case file and not in recent.toml).
// Finder's files are left alone. dry counts
// without removing.
func (c *ResultCache) Prune(keep func(evidence.BufferID) bool, dry bool) (PruneStats, error) {
	var st PruneStats
	var legacy, temp []string
	packs, err := c.Packs(func(p string, d fs.DirEntry) {
		name := d.Name()
		switch {
		case d.IsDir() && isHex(name, 64):
			st.Legacy++
			legacy = append(legacy, p)
			_ = filepath.WalkDir(p, func(_ string, e fs.DirEntry, err error) error {
				if err == nil && !e.IsDir() {
					if fi, err := e.Info(); err == nil {
						st.LegacyFiles++
						st.LegacyBytes += diskSize(fi)
					}
				}
				return nil
			})
		case fsutil.IsTemp(name):
			if fi, err := d.Info(); err == nil && time.Since(fi.ModTime()) > time.Hour {
				st.Temp++
				temp = append(temp, p)
			}
		default:
			st.Stray++
		}
	})
	if err != nil {
		return st, err
	}
	var gone []PackInfo
	for _, p := range packs {
		if keep != nil && keep(p.Sample) {
			st.Kept++
			st.KeptBytes += p.Size
			continue
		}
		st.Packs++
		st.PackBytes += p.Size
		gone = append(gone, p)
	}
	if dry {
		return st, nil
	}
	var errs []error
	for _, p := range legacy {
		if err := os.RemoveAll(p); err != nil {
			errs = append(errs, err)
		}
	}
	for _, p := range temp {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	for _, p := range gone {
		unlock := c.lock(p.Sample)
		if err := os.Remove(p.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		unlock()
	}
	if err := errors.Join(errs...); err != nil {
		return st, fmt.Errorf("engine: result cache: prune: %w", err)
	}
	return st, nil
}

// PackSlot is one slot of a pack as its header lists it.
type PackSlot struct {
	Key   ResultKey
	Bytes int64 // the slot's compressed frame
}

// ReadPackSlots lists the slots of the pack at path (tools/homestat).
func ReadPackSlots(path string, sample evidence.BufferID) ([]PackSlot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	slots, _, ok := readHeader(bufio.NewReaderSize(f, 4096), sample)
	if !ok {
		return nil, errCorrupt
	}
	out := make([]PackSlot, len(slots))
	for i, s := range slots {
		out[i] = PackSlot{Key: s.key, Bytes: s.size}
	}
	return out, nil
}
