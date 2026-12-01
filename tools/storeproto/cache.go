package main

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"flag"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"

	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
)

// Mirrors of internal/engine's cache entry: gob decodes by field name, so
// these read SBRC1 files without exporting engine's types.
type pEntry struct {
	Key      pKey
	Evidence []pEvidence
	Gaps     []evidence.Gap
}

type pKey struct {
	Sample                      evidence.BufferID
	Slot, Name, Version, Config string
}

type pSpan struct {
	Self     bool
	BufferID [32]byte
	Offset   int64
	Length   int64
	Label    string
}

type pEvidence struct {
	Key        string
	Kind       uint8
	Source     string
	Value      string
	Spans      []pSpan
	Meta       map[string]string
	Children   []pEvidence
	Prevalence *evidence.Prevalence
}

const magic1 = "SBRC1\n"

// decodeGob decodes one SBRC1 entry, as engine.ResultCache.Get does.
func decodeGob(b []byte) error {
	var e pEntry
	if !bytes.HasPrefix(b, []byte(magic1)) {
		return fmt.Errorf("bad magic")
	}
	return gob.NewDecoder(bytes.NewReader(b[len(magic1):])).Decode(&e)
}

func alloc(fi fs.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Blocks * 512
	}
	return fi.Size()
}

func blocks(n int64) int64 { return (n + 4095) / 4096 * 4096 }

// cacheCmd compares the result cache's formats on a copy of real entries:
//
//   - today: one SBRC1 file (gob) per slot per sample;
//   - zstd: the same files, each compressed (SBRC2);
//   - pack: one file per sample holding every slot, each compressed;
//
// and, for the reopen budget, the time to read and decode one sample's
// every slot in each format.
func cacheCmd(args []string) error {
	fs := flag.NewFlagSet("cache", flag.ExitOnError)
	dir := fs.String("dir", "", "a copy of cache/ (or of some of its <ab> folders)")
	level := fs.Int("level", 3, "zstd level")
	_ = fs.Parse(args)
	if err := notLive(*dir); err != nil {
		return err
	}
	var samples []string
	tops, err := os.ReadDir(*dir)
	if err != nil {
		return err
	}
	for _, t := range tops {
		if !t.IsDir() {
			continue
		}
		ds, err := os.ReadDir(filepath.Join(*dir, t.Name()))
		if err != nil {
			return err
		}
		for _, d := range ds {
			if d.IsDir() {
				samples = append(samples, filepath.Join(*dir, t.Name(), d.Name()))
			}
		}
	}
	fmt.Printf("%d sample folders\n", len(samples))
	enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(*level)))
	dec, _ := zstd.NewReader(nil)
	type slotStat struct{ n, raw, rawAlloc, z, zBlocks int64 }
	slots := map[string]*slotStat{}
	var packBlocks, packBytes, kvBytes int64
	var tToday, tZstd, tPack []time.Duration
	var worst struct {
		d    time.Duration
		path string
		raw  int64
	}
	packs := map[string][]byte{}
	for _, sd := range samples {
		ents, err := os.ReadDir(sd)
		if err != nil {
			return err
		}
		var pack bytes.Buffer
		var hdr []byte
		var zs [][]byte
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".sbr") {
				continue
			}
			p := filepath.Join(sd, e.Name())
			fi, err := e.Info()
			if err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			slot := strings.TrimSuffix(e.Name(), ".sbr")
			st := slots[slot]
			if st == nil {
				st = &slotStat{}
				slots[slot] = st
			}
			z := enc.EncodeAll(b, nil)
			st.n++
			st.raw += fi.Size()
			st.rawAlloc += alloc(fi)
			st.z += int64(len(z))
			st.zBlocks += blocks(int64(len(z)))
			kvBytes += int64(len(z)) + int64(len(slot)) + 48
			hdr = binary.AppendUvarint(hdr, uint64(len(slot)))
			hdr = append(hdr, slot...)
			hdr = binary.AppendUvarint(hdr, uint64(len(z)))
			zs = append(zs, z)
		}
		pack.Write(binary.AppendUvarint(nil, uint64(len(hdr))))
		pack.Write(hdr)
		for _, z := range zs {
			pack.Write(z)
		}
		packBytes += int64(pack.Len())
		packBlocks += blocks(int64(pack.Len()))
		packs[sd] = pack.Bytes()
	}
	// Timing: a reopen reads and decodes every slot of one sample. Files
	// are read from disk (today's), from memory for the compressed forms,
	// so the comparison is decode cost, plus the file opens today pays.
	order := rand.New(rand.NewPCG(7, 7)).Perm(len(samples)) //nolint:gosec // a sampling order, not a secret
	if len(order) > 500 {
		order = order[:500]
	}
	for _, i := range order {
		sd := samples[i]
		ents, _ := os.ReadDir(sd)
		var raws [][]byte
		s := time.Now()
		var raw int64
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".sbr") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(sd, e.Name()))
			if err != nil {
				return err
			}
			raw += int64(len(b))
			if err := decodeGob(b); err != nil {
				return fmt.Errorf("%s/%s: %w", sd, e.Name(), err)
			}
			raws = append(raws, b)
		}
		d := time.Since(s)
		tToday = append(tToday, d)
		if d > worst.d {
			worst.d, worst.path, worst.raw = d, sd, raw
		}
		zs := make([][]byte, len(raws))
		for j, b := range raws {
			zs[j] = enc.EncodeAll(b, nil)
		}
		s = time.Now()
		for _, z := range zs {
			b, err := dec.DecodeAll(z, nil)
			if err != nil {
				return err
			}
			if err := decodeGob(b); err != nil {
				return err
			}
		}
		tZstd = append(tZstd, time.Since(s))
		pk := packs[sd]
		s = time.Now()
		if err := readPack(dec, pk); err != nil {
			return err
		}
		tPack = append(tPack, time.Since(s))
	}
	names := make([]string, 0, len(slots))
	for k := range slots {
		names = append(names, k)
	}
	sort.Strings(names)
	var tr, ta, tz, tzb, tn int64
	fmt.Printf("\n%-30s %9s %12s %12s %12s %12s\n", "slot", "entries", "raw", "on disk", "zstd", "zstd on disk")
	for _, k := range names {
		s := slots[k]
		fmt.Printf("%-30s %9d %12s %12s %12s %12s\n", k, s.n, mib(s.raw), mib(s.rawAlloc), mib(s.z), mib(s.zBlocks))
		tr += s.raw
		ta += s.rawAlloc
		tz += s.z
		tzb += s.zBlocks
		tn += s.n
	}
	fmt.Printf("%-30s %9d %12s %12s %12s %12s\n", "all", tn, mib(tr), mib(ta), mib(tz), mib(tzb))
	fmt.Printf("\npack per sample: %d files, %s, %s on disk\n", len(samples), mib(packBytes), mib(packBlocks))
	fmt.Printf("one key-value file (no block rounding, 48 B a record): %s\n", mib(kvBytes))
	fmt.Printf("ratio raw/zstd %.2fx; today on disk / pack on disk %.2fx\n", float64(tr)/float64(tz), float64(ta)/float64(packBlocks))
	fmt.Printf("\nread+decode one sample's slots (n=%d, %s):\n", len(tToday), runtime.GOARCH)
	fmt.Printf("  today (files, gob):     %s\n", timings(tToday))
	fmt.Printf("  zstd per entry:         %s\n", timings(tZstd))
	fmt.Printf("  pack (zstd, in memory): %s\n", timings(tPack))
	fmt.Printf("  slowest today: %v for %s raw (%s)\n", worst.d.Round(time.Microsecond), mib(worst.raw), filepath.Base(worst.path))
	return nil
}

// readPack decodes every slot of one pack: a uvarint header length, the
// header (per slot: uvarint name length, name, uvarint frame length), then
// the zstd frames in order.
func readPack(dec *zstd.Decoder, pk []byte) error {
	errShort := fmt.Errorf("short pack")
	next := func(b []byte) (int, []byte, error) {
		v, m := binary.Uvarint(b)
		if m <= 0 || v > uint64(len(b)-m) { //nolint:gosec // m <= len(b)
			return 0, nil, errShort
		}
		return int(v), b[m:], nil //nolint:gosec // v <= len(b)
	}
	hl, rest, err := next(pk)
	if err != nil {
		return err
	}
	hdr, body := rest[:hl], rest[hl:]
	for len(hdr) > 0 {
		var sl, zl int
		if sl, hdr, err = next(hdr); err != nil {
			return err
		}
		hdr = hdr[sl:]
		v, m := binary.Uvarint(hdr)
		if m <= 0 || v > uint64(len(body)) {
			return errShort
		}
		zl, hdr = int(v), hdr[m:] //nolint:gosec // v <= len(body)
		b, err := dec.DecodeAll(body[:zl], nil)
		if err != nil {
			return err
		}
		body = body[zl:]
		if err := decodeGob(b); err != nil {
			return err
		}
	}
	return nil
}

func mib(n int64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }

// chaffCmd times opening a copy of a chaff build and its first lookups,
// which fault the mapped pages in.
func chaffCmd(args []string) error {
	fs := flag.NewFlagSet("chaff", flag.ExitOnError)
	dir := fs.String("dir", "", "a copy of chaff/")
	_ = fs.Parse(args)
	if err := notLive(*dir); err != nil {
		return err
	}
	var before, after syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &before)
	s := time.Now()
	f, err := chaff.OpenCurrent(*dir)
	if err != nil {
		return err
	}
	open := time.Since(s)
	defer func() { _ = f.Close() }()
	words := []string{"kernel32.dll", "GetProcAddress", "Microsoft Corporation", "This program cannot be run in DOS mode",
		"zq8V!rp-unlikely", "http://schemas.microsoft.com/SMI/2005/WindowsSettings", "%s\\%s", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"}
	s = time.Now()
	for i := range 1000 {
		_ = f.Score(fmt.Sprintf("%s-%d", words[i%len(words)], i))
	}
	first := time.Since(s)
	s = time.Now()
	for i := range 1000 {
		_ = f.Score(fmt.Sprintf("%s-%d", words[i%len(words)], i))
	}
	warm := time.Since(s)
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &after)
	fmt.Printf("chaff open %v; 1,000 scores first %v, again %v; max RSS %d MiB; page faults %d\n",
		open, first, warm, after.Maxrss>>20, after.Majflt-before.Majflt+after.Minflt-before.Minflt)
	return nil
}

// fsyncCmd times writing n small files by temporary file and rename, with
// and without File.Sync (F_FULLFSYNC on darwin) before the rename: the
// result cache's write path under ADR 0004.
func fsyncCmd(args []string) error {
	fs := flag.NewFlagSet("fsync", flag.ExitOnError)
	dir := fs.String("dir", "", "a scratch directory")
	n := fs.Int("n", 300, "files per mode")
	_ = fs.Parse(args)
	if err := notLive(*dir); err != nil {
		return err
	}
	data := make([]byte, 12<<10)
	for _, sync := range []bool{false, true} {
		var ts timings
		for i := range *n {
			s := time.Now()
			f, err := os.CreateTemp(*dir, ".tmp-*")
			if err != nil {
				return err
			}
			if _, err := f.Write(data); err != nil {
				return err
			}
			if sync {
				if err := f.Sync(); err != nil {
					return err
				}
			}
			if err := f.Close(); err != nil {
				return err
			}
			if err := os.Rename(f.Name(), filepath.Join(*dir, fmt.Sprintf("e%v-%d", sync, i))); err != nil {
				return err
			}
			ts = append(ts, time.Since(s))
		}
		fmt.Printf("sync=%v: %s\n", sync, ts)
	}
	return nil
}
