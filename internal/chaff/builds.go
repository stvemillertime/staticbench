package chaff

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"golang.org/x/sys/unix"

	"staticbench/internal/fsutil"
	"staticbench/internal/strx"
	"staticbench/internal/tomlsafe"
)

// Builds live under the chaff root (~/.staticbench/chaff/), one directory
// per build ID, each holding strings.sst, ngram<N>.fuse and manifest.toml.
// A build is assembled in a hidden temporary directory and published by
// renaming it into place; then the "current" file, which names the live
// build, is replaced by rename. Readers therefore see a whole build or the
// previous one, never a partial one. Builds are never modified after
// publishing, so a case can record the ID it used.

const (
	// ExactFile is the exact tier's file name inside a build.
	ExactFile = "strings.sst"
	// ManifestFile describes a build.
	ManifestFile = "manifest.toml"
	// CurrentFile, in the chaff root, holds the live build ID.
	CurrentFile = "current"

	manifestFormat = 2 // 2: rare.fuse, exact min-df, sharded fuse files
	// manifestReserve is the budget kept back for manifest.toml.
	manifestReserve = 64 << 10
)

// DefaultExactMinDF is the default exact tier split T.
const DefaultExactMinDF = 2

// DefaultNgramFloor is the default budget share kept for the n-gram tier.
const DefaultNgramFloor = 300_000_000

// ErrNoBuild means the chaff root has no published build.
var ErrNoBuild = errors.New("chaff: no build yet (run staticbench chaff build)")

// Manifest is manifest.toml.
type Manifest struct {
	Format     int       `toml:"format"`
	BuildID    string    `toml:"build_id"`
	Created    time.Time `toml:"created"`
	KeyVersion int       `toml:"key_version"`
	Corpora    []string  `toml:"corpora"` // goodware corpora read; empty = all
	Budget     int64     `toml:"budget"`  // bytes; 0 = none
	NgramFloor int64     `toml:"ngram_floor"`
	Total      int64     `toml:"total"` // bytes of the build's files

	Files   int    `toml:"files"` // goodware files read
	Failed  int    `toml:"failed"`
	Bytes   int64  `toml:"bytes"`
	Strings uint64 `toml:"strings"`
	MinLen  int    `toml:"min_len"`
	// Unicode: the build's strx found non-ASCII text too (UTF-16LE beyond
	// ASCII, UTF-8). A build without it scores such a string Unknown.
	Unicode  bool     `toml:"unicode"`
	OS       []string `toml:"os"`
	Overflow []string `toml:"os_overflow"`

	Exact ManifestExact `toml:"exact"`
	Rare  ManifestRare  `toml:"rare"`
	Ngram ManifestNgram `toml:"ngram"`
}

// ManifestRare describes rare.fuse: the exact keys seen in fewer than
// Below goodware files. File is empty when the build has none (T = 1).
type ManifestRare struct {
	File   string `toml:"file"`
	Keys   uint64 `toml:"keys"`
	Size   int64  `toml:"size"`
	SHA256 string `toml:"sha256"`
	Below  int    `toml:"below"`
}

// ManifestExact describes strings.sst. Splits project the exact tier
// split from its df histogram (Stats.ExactSplits).
type ManifestExact struct {
	File           string       `toml:"file"`
	Keys           uint64       `toml:"keys"` // keys in strings.sst (df ≥ MinDF)
	Size           int64        `toml:"size"`
	SHA256         string       `toml:"sha256"`
	MinDFRequested int          `toml:"min_df_requested"`
	MinDF          int          `toml:"min_df"` // T after budget fitting
	Splits         []ExactSplit `toml:"split"`
}

// ManifestNgram describes the n-gram tier. MinDF is the value the budget
// fitting settled on; MinDFRequested is what the build asked for.
type ManifestNgram struct {
	File           string   `toml:"file"`
	N              int      `toml:"n"`
	MinDFRequested int      `toml:"min_df_requested"`
	MinDF          int      `toml:"min_df"`
	ExcludeOS      []string `toml:"exclude_os"`
	Files          int      `toml:"files"` // goodware files whose windows count
	Keys           uint64   `toml:"keys"`
	Size           int64    `toml:"size"`
	SHA256         string   `toml:"sha256"`
}

// BuildOptions configure Build. Zero values are the defaults.
type BuildOptions struct {
	Options
	N      int   // window length (default DefaultN)
	MinDF  int   // minimum goodware files sharing a window (default 2)
	Budget int64 // total bytes for the build; 0 = no limit
	// ExactMinDF is T, the exact tier split (default 2): strings in T or
	// more goodware files keep counts and OS bits in strings.sst, the rest
	// go to rare.fuse. 1 keeps every string in strings.sst. The budget
	// fitting may raise it.
	ExactMinDF int
	// NgramFloor is the part of Budget kept for the n-gram tier when
	// fitting the exact tier; 0 keeps none (staticbench chaff build
	// defaults it to DefaultNgramFloor). Ignored without a budget.
	NgramFloor int64
	ExcludeOS  []string // OS directories left out of the n-gram tier
	Corpora    []string // recorded in the manifest
	Now        func() time.Time
}

// Result is a published build.
type Result struct {
	ID       string
	Dir      string
	Manifest Manifest
	Stats    Stats
}

// Build runs the goodware pass and publishes a new build under root:
// strings.sst, the n-gram tier fitted to the budget, and manifest.toml.
// The new build becomes current. On any error nothing is published.
func Build(ctx context.Context, sources []Source, root string, opts BuildOptions) (res Result, err error) {
	if opts.N == 0 {
		opts.N = DefaultN
	}
	if opts.N < MinN || opts.N > MaxN {
		return res, fmt.Errorf("chaff: window length %d outside [%d, %d]", opts.N, MinN, MaxN)
	}
	if opts.MinDF <= 0 {
		opts.MinDF = 2
	}
	if opts.ExactMinDF <= 0 {
		opts.ExactMinDF = DefaultExactMinDF
	}
	if opts.Budget <= 0 {
		opts.NgramFloor = 0
	} else if opts.NgramFloor < 0 || opts.NgramFloor >= opts.Budget-manifestReserve {
		return res, fmt.Errorf("%w: the %s n-gram floor leaves nothing of the %s budget for the exact tier", ErrBudget, FormatSize(opts.NgramFloor), FormatSize(opts.Budget))
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MinLen <= 0 {
		opts.MinLen = strx.DefaultMinLen
	}
	excluded, err := excluder(sources, opts.ExcludeOS)
	if err != nil {
		return res, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return res, err
	}
	tmp, err := os.MkdirTemp(root, ".build-*")
	if err != nil {
		return res, err
	}
	defer func() {
		if rerr := os.RemoveAll(tmp); rerr != nil && err == nil {
			err = rerr
		}
	}()
	runs := filepath.Join(tmp, ".runs")
	if err := os.Mkdir(runs, 0o700); err != nil {
		return res, err
	}
	out := filepath.Join(tmp, "build")
	if err := os.Mkdir(out, 0o700); err != nil {
		return res, err
	}

	var st Stats
	pr, err := pass(ctx, sources, opts.Options, opts.N, excluded, runs, &st)
	if err != nil {
		return res, err
	}
	exactPath, rarePath := filepath.Join(out, ExactFile), filepath.Join(out, RareFile)
	keepEx, exHist, err := mergeExactPass(pr, runs, &st)
	res.Stats = st
	if err != nil {
		return res, err
	}
	// The exact tier gets the budget less the n-gram floor; T rises until
	// strings.sst and rare.fuse fit.
	exAvail := int64(-1)
	if opts.Budget > 0 {
		exAvail = opts.Budget - manifestReserve - opts.NgramFloor
	}
	t, err := fitExactMinDF(exHist, opts.ExactMinDF, exAvail, pr.osNames)
	if err != nil {
		return res, fmt.Errorf("%w (budget %s less the %s n-gram floor; raise --budget or lower --ngram-floor)",
			err, FormatSize(opts.Budget), FormatSize(opts.NgramFloor))
	}
	suf := exHist.suffix()
	commonAt := func(d int) uint64 {
		if d >= len(suf) {
			return 0
		}
		return suf[d]
	}
	var split splitOut
	for {
		split, err = writeSplit(keepEx, t, exactPath, rarePath, commonAt(t), st.Keys-commonAt(t), uint64(st.Files), pr.osNames) //nolint:gosec // a count
		if err != nil {
			return res, err
		}
		if exAvail < 0 || split.SSTSize+split.RareSize <= exAvail || split.Common == 0 {
			break
		}
		// The estimate was short: move the next df down to rare.fuse.
		for c := commonAt(t); t < len(suf) && commonAt(t) == c; {
			t++
		}
	}
	if exAvail >= 0 && split.SSTSize+split.RareSize > exAvail {
		return res, fmt.Errorf("%w: rare.fuse alone is %s of the %s left for the exact tier (budget %s less the %s n-gram floor; raise --budget or lower --ngram-floor)",
			ErrBudget, FormatSize(split.RareSize), FormatSize(exAvail), FormatSize(opts.Budget), FormatSize(opts.NgramFloor))
	}
	if err := os.Remove(keepEx); err != nil {
		return res, err
	}
	exactSize := split.SSTSize + split.RareSize
	avail := int64(-1)
	if opts.Budget > 0 {
		avail = opts.Budget - exactSize - manifestReserve
	}
	keep := filepath.Join(runs, "ngram.keep")
	hist, err := mergeNgrams(pr.ngram, keep, opts.MinDF)
	if err != nil {
		return res, err
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	ngramName := NgramFile(opts.N)
	fit, err := buildNgram(keep, hist, filepath.Join(out, ngramName), opts.N, opts.MinDF, avail, uint64(st.Files)) //nolint:gosec // a count
	if err != nil {
		return res, err
	}
	if err := os.RemoveAll(runs); err != nil {
		return res, err
	}

	m := Manifest{
		Format: manifestFormat, Created: opts.Now().UTC().Truncate(time.Second), KeyVersion: KeyVersion,
		Corpora: opts.Corpora, Budget: opts.Budget, NgramFloor: opts.NgramFloor, Total: exactSize + fit.Size,
		Files: st.Files, Failed: len(st.Failed), Bytes: st.Bytes, Strings: st.Strings, MinLen: opts.MinLen, Unicode: true,
		OS: st.OS, Overflow: st.Overflow,
		Exact: ManifestExact{
			File: ExactFile, Keys: split.Common, Size: split.SSTSize, MinDFRequested: opts.ExactMinDF, MinDF: t,
			Splits: st.ExactSplits,
		},
		Ngram: ManifestNgram{
			File: ngramName, N: opts.N, MinDFRequested: opts.MinDF, MinDF: fit.MinDF,
			ExcludeOS: opts.ExcludeOS, Files: pr.ngramFiles, Keys: fit.Keys, Size: fit.Size,
		},
	}
	if m.Exact.SHA256, err = fileSHA256(exactPath); err != nil {
		return res, err
	}
	if split.RareSize > 0 {
		m.Rare = ManifestRare{File: RareFile, Keys: split.Rare, Size: split.RareSize, Below: t}
		if m.Rare.SHA256, err = fileSHA256(rarePath); err != nil {
			return res, err
		}
	}
	if m.Ngram.SHA256, err = fileSHA256(filepath.Join(out, ngramName)); err != nil {
		return res, err
	}
	id, err := publish(root, out, &m)
	if err != nil {
		return res, err
	}
	return Result{ID: id, Dir: filepath.Join(root, id), Manifest: m, Stats: st}, nil
}

// excluder validates the excluded OS names against the sources and returns
// the n-gram filter: a file is left out when it has OS directories and all
// of them are excluded.
func excluder(sources []Source, exclude []string) (func(Source) bool, error) {
	if len(exclude) == 0 {
		return func(Source) bool { return false }, nil
	}
	have := map[string]bool{}
	for _, s := range sources {
		for _, o := range s.OS {
			have[o] = true
		}
	}
	ex := map[string]bool{}
	for _, e := range exclude {
		if !have[e] {
			names := make([]string, 0, len(have))
			for n := range have {
				names = append(names, n)
			}
			slices.Sort(names)
			return nil, fmt.Errorf("chaff: --exclude-os %q is not an OS directory of the goodware (have: %s)", e, strings.Join(names, ", "))
		}
		ex[e] = true
	}
	return func(s Source) bool {
		if len(s.OS) == 0 {
			return false
		}
		for _, o := range s.OS {
			if !ex[o] {
				return false
			}
		}
		return true
	}, nil
}

// publish writes the manifest into dir, renames dir to the next build ID
// under root and makes it current. A lock on root serializes concurrent
// builds' ID assignment.
func publish(root, dir string, m *Manifest) (string, error) {
	lock, err := os.OpenFile(filepath.Join(root, ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return "", err
	}
	defer func() { _ = lock.Close() }()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil { //nolint:gosec // an fd
		return "", err
	}
	ids, err := Builds(root)
	if err != nil {
		return "", err
	}
	seq := 1
	if len(ids) > 0 {
		last, _ := buildSeq(ids[len(ids)-1])
		seq = last + 1
	}
	id := fmt.Sprintf("%04d-%s", seq, m.Created.UTC().Format("20060102T150405Z"))
	m.BuildID = id
	if err := writeFileSync(filepath.Join(dir, ManifestFile), func(w io.Writer) error {
		return toml.NewEncoder(w).Encode(m)
	}); err != nil {
		return "", err
	}
	if err := fsutil.SyncDir(dir); err != nil {
		return "", err
	}
	if err := fsutil.Move(dir, filepath.Join(root, id)); err != nil {
		return "", err
	}
	if err := writeFileSync(filepath.Join(root, CurrentFile), func(w io.Writer) error {
		_, err := io.WriteString(w, id+"\n")
		return err
	}); err != nil {
		return "", err
	}
	return id, fsutil.SyncDir(root)
}

// buildSeq parses a build ID's sequence number.
func buildSeq(id string) (int, bool) {
	i := strings.IndexByte(id, '-')
	if i <= 0 {
		return 0, false
	}
	n, err := strconv.Atoi(id[:i])
	return n, err == nil && n > 0
}

// Builds lists the published build IDs under root, oldest first.
func Builds(root string) ([]string, error) {
	ents, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range ents {
		if _, ok := buildSeq(e.Name()); ok && e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			ids = append(ids, e.Name())
		}
	}
	slices.SortFunc(ids, func(a, b string) int {
		x, _ := buildSeq(a)
		y, _ := buildSeq(b)
		return x - y
	})
	return ids, nil
}

// Current returns the live build ID, or ErrNoBuild.
func Current(root string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, CurrentFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNoBuild
	}
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(b))
	if _, ok := buildSeq(id); !ok || strings.ContainsAny(id, `/\`) || strings.HasPrefix(id, ".") {
		return "", fmt.Errorf("%w: current names %q", ErrCorrupt, id)
	}
	return id, nil
}

// ReadManifest reads a build's manifest.toml.
func ReadManifest(dir string) (Manifest, error) {
	var m Manifest
	_, err := tomlsafe.DecodeFile(filepath.Join(dir, ManifestFile), &m)
	if err != nil {
		return m, err
	}
	if m.Format != manifestFormat {
		return m, fmt.Errorf("chaff: manifest format %d, this build reads %d; rebuild it", m.Format, manifestFormat)
	}
	return m, nil
}

func writeFileSync(path string, fill func(io.Writer) error) error {
	return fsutil.WriteAtomicFunc(path, 0o600, fill)
}

func fileSize(path string) (int64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ParseSize parses a byte size such as "900MB", "1.5GB", "512MiB" or
// "1048576". KB/MB/GB/TB are decimal; KiB/MiB/GiB/TiB are binary.
func ParseSize(s string) (int64, error) {
	t := strings.TrimSpace(s)
	units := []struct {
		suffix string
		mult   float64
	}{
		{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40},
		{"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"TB", 1e12}, {"B", 1},
	}
	mult := 1.0
	for _, u := range units {
		if strings.HasSuffix(strings.ToUpper(t), strings.ToUpper(u.suffix)) && (len(u.suffix) != 3 || t[len(t)-2] == 'i') {
			t, mult = strings.TrimSpace(t[:len(t)-len(u.suffix)]), u.mult
			break
		}
	}
	v, err := strconv.ParseFloat(t, 64)
	if err != nil || v < 0 || v*mult > 1<<62 {
		return 0, fmt.Errorf("chaff: bad size %q (e.g. 900MB, 1GiB)", s)
	}
	return int64(v * mult), nil
}

// FormatSize shows bytes in decimal units ("812.4 MB").
func FormatSize(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.2f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1f kB", float64(n)/1e3)
	}
	return fmt.Sprintf("%d B", n)
}
