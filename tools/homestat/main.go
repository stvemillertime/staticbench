// Command homestat measures a staticbench home on disk, read only: the
// result cache by slot (files, logical and allocated bytes, stray files,
// entries whose sample is in no corpus, and what zstd would save on a
// sample of entries), the store (blobs, bytes, blobs no sample row names),
// and the index: its files, its rows (keys, lone keys, postings) and, with
// -btrees, each B-tree's size (dbstat). It is the review's baseline tool;
// it never writes to the home and never reads a
// sample's bytes, only its size. The index is opened with immutable=1, so
// run it while no staticbench process is writing.
//
// The cache is read in both formats: one pack per sample
// (cache/<ab>/<sha256>.sbp, SBRC2: each slot's compressed frame is tallied
// under its slot as "<slot>@<name> (pack)", the pack's allocated bytes
// under "packs"), and the folders before it (cache/<ab>/<sha256>/<slot>@
// <name>.sbr, SBRC1), which `staticbench cache prune` removes.
//
//	go run ./tools/homestat [-home ~/.staticbench] [-zstd 2000] [-json]
//	go run -tags sqlite_dbstat ./tools/homestat -btrees   # with each B-tree's size
package main

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/klauspost/compress/zstd"
	_ "github.com/mattn/go-sqlite3"

	"staticbench/internal/engine"
)

type tally struct {
	Files     int64 `json:"files"`
	Bytes     int64 `json:"bytes"`
	Allocated int64 `json:"allocated"`
}

func (t *tally) add(fi fs.FileInfo) {
	t.Files++
	t.Bytes += fi.Size()
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		t.Allocated += st.Blocks * 512
	}
}

type report struct {
	Home        string            `json:"home"`
	Took        string            `json:"took"`
	Files       map[string]tally  `json:"files"` // top-level entries of the home
	CacheSlots  map[string]*tally `json:"cache_slots"`
	CacheDirs   int64             `json:"cache_sample_dirs"`
	CacheStray  map[string]int64  `json:"cache_stray"` // .DS_Store, .tmp-*, other
	CacheOrphan tally             `json:"cache_orphans"`
	SizeBuckets map[string]int64  `json:"cache_entry_sizes"`
	Packs       tally             `json:"cache_packs"`
	Legacy      tally             `json:"cache_sbrc1"`
	Index       *indexStat        `json:"index,omitempty"`
	Zstd        *zstdStat         `json:"zstd,omitempty"`
	Store       tally             `json:"store"`
	StoreOrphan tally             `json:"store_orphans"`
	Samples     int64             `json:"index_samples"`
	Warnings    []string          `json:"warnings,omitempty"`
}

// indexStat is index.db's rows and, with -btrees, its B-trees.
type indexStat struct {
	Schema   int              `json:"schema"`
	Keys     int64            `json:"keys"`
	Lone     int64            `json:"lone_keys"` // keys one sample carries (schema 7)
	Postings int64            `json:"postings"`
	Free     int64            `json:"free_pages"`
	BTrees   map[string]int64 `json:"btrees,omitempty"` // bytes per table or index
}

type zstdStat struct {
	Entries int64   `json:"entries"`
	Raw     int64   `json:"raw"`
	Level3  int64   `json:"zstd3"`
	Ratio   float64 `json:"ratio"`
}

func main() {
	home := flag.String("home", filepath.Join(os.Getenv("HOME"), ".staticbench"), "the staticbench home")
	nz := flag.Int("zstd", 2000, "cache entries to compress as a sample (0: skip)")
	asJSON := flag.Bool("json", false, "print JSON")
	btrees := flag.Bool("btrees", false, "measure each B-tree of index.db (reads the whole file)")
	flag.Parse()
	start := time.Now()
	r := &report{Home: *home, Files: map[string]tally{}, CacheSlots: map[string]*tally{},
		CacheStray: map[string]int64{}, SizeBuckets: map[string]int64{}}

	samples, err := loadSamples(filepath.Join(*home, "index.db"))
	if err != nil {
		r.Warnings = append(r.Warnings, "index: "+err.Error()+" (orphan counts skipped)")
	}
	r.Samples = int64(len(samples))
	if st, err := statIndex(filepath.Join(*home, "index.db"), *btrees); err != nil {
		r.Warnings = append(r.Warnings, "index rows: "+err.Error())
	} else {
		r.Index = st
	}

	ents, err := os.ReadDir(*home)
	if err != nil {
		fmt.Fprintln(os.Stderr, "homestat:", err)
		os.Exit(1)
	}
	for _, e := range ents {
		var t tally
		_ = filepath.WalkDir(filepath.Join(*home, e.Name()), func(p string, d fs.DirEntry, err error) error { //nolint:gosec // G703: the home is the operator's own -home flag
			if err != nil || d.IsDir() {
				return nil //nolint:nilerr // an unreadable entry is skipped; the walk goes on
			}
			if fi, err := d.Info(); err == nil {
				t.add(fi)
			}
			return nil
		})
		r.Files[e.Name()] = t
	}

	var entries []string
	walkCache(filepath.Join(*home, "cache"), samples, r, &entries)
	if *nz > 0 && len(entries) > 0 {
		r.Zstd = sampleZstd(entries, *nz)
	}
	walkStore(filepath.Join(*home, "store"), samples, r)
	r.Took = time.Since(start).Round(time.Millisecond).String()

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
		return
	}
	printText(r)
}

// loadSamples reads every sample's sha256 from the index, opened immutable
// (no locks, no WAL): the home must not be written meanwhile.
func loadSamples(path string) (map[[32]byte]struct{}, error) {
	if _, err := os.Stat(path); err != nil { //nolint:gosec // G703: the home is the operator's own -home flag
		return nil, err
	}
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	rows, err := db.Query(`SELECT sha256 FROM sample`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[[32]byte]struct{}{}
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		var k [32]byte
		copy(k[:], b)
		out[k] = struct{}{}
	}
	return out, rows.Err()
}

// statIndex counts index.db's rows, read only and immutable.
func statIndex(path string, btrees bool) (*indexStat, error) {
	if _, err := os.Stat(path); err != nil { //nolint:gosec // G703: the home is the operator's own -home flag
		return nil, err
	}
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	st := &indexStat{}
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&st.Schema); err != nil {
		return nil, err
	}
	_ = db.QueryRow(`PRAGMA freelist_count`).Scan(&st.Free)
	_ = db.QueryRow(`SELECT count(*) FROM evidence_key`).Scan(&st.Keys)
	_ = db.QueryRow(`SELECT count(*) FROM posting`).Scan(&st.Postings)
	if st.Schema >= 7 {
		_ = db.QueryRow(`SELECT count(*) FROM lone`).Scan(&st.Lone)
	}
	if btrees {
		rows, err := db.Query(`SELECT name, sum(pgsize) FROM dbstat GROUP BY name`)
		if err != nil {
			return st, fmt.Errorf("dbstat (build with -tags sqlite_dbstat): %w", err)
		}
		defer func() { _ = rows.Close() }()
		st.BTrees = map[string]int64{}
		for rows.Next() {
			var n string
			var b int64
			if err := rows.Scan(&n, &b); err != nil {
				return st, err
			}
			st.BTrees[n] = b
		}
	}
	return st, nil
}

func sha(name string) ([32]byte, bool) {
	var k [32]byte
	if len(name) != 64 {
		return k, false
	}
	b, err := hex.DecodeString(name)
	if err != nil {
		return k, false
	}
	copy(k[:], b)
	return k, true
}

func bucket(n int64) string {
	switch {
	case n < 1<<10:
		return "a <1K"
	case n < 4<<10:
		return "b 1-4K"
	case n < 16<<10:
		return "c 4-16K"
	case n < 64<<10:
		return "d 16-64K"
	case n < 1<<20:
		return "e 64K-1M"
	default:
		return "f >=1M"
	}
}

// walkCache tallies cache/<ab>/<sha256>/<slot>@<name>.sbr; the other
// folders under cache/ (rules, llm, wasm, library) are tallied by name.
func walkCache(dir string, samples map[[32]byte]struct{}, r *report, entries *[]string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error { //nolint:gosec // G703: the home is the operator's own -home flag
		if err != nil {
			return nil //nolint:nilerr // an unreadable entry is skipped; the walk goes on
		}
		rel, _ := filepath.Rel(dir, p)
		parts := strings.Split(rel, string(filepath.Separator))
		if d.IsDir() {
			if len(parts) == 2 && len(parts[0]) == 2 {
				r.CacheDirs++
			}
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil //nolint:nilerr // an unreadable entry is skipped; the walk goes on
		}
		name := d.Name()
		if hexName, ok := strings.CutSuffix(name, engine.PackExt); ok && len(parts) == 2 && len(parts[0]) == 2 {
			k, isSHA := sha(hexName)
			if isSHA {
				r.Packs.add(fi)
				r.SizeBuckets[bucket(fi.Size())]++
				if slots, err := engine.ReadPackSlots(p, k); err == nil {
					for _, sl := range slots {
						slot := sl.Key.Slot + "@" + sl.Key.Name + " (pack)"
						t := r.CacheSlots[slot]
						if t == nil {
							t = &tally{}
							r.CacheSlots[slot] = t
						}
						t.Files++
						t.Bytes += sl.Bytes
					}
				}
				if _, in := samples[k]; samples != nil && !in {
					r.CacheOrphan.add(fi)
				}
				return nil
			}
		}
		switch {
		case name == ".DS_Store":
			r.CacheStray[".DS_Store"]++
			return nil
		case strings.HasPrefix(name, ".tmp-"):
			r.CacheStray[".tmp-*"]++
			return nil
		}
		if len(parts) != 3 || len(parts[0]) != 2 || !strings.HasSuffix(name, ".sbr") {
			slot := "other:" + parts[0]
			if len(parts[0]) == 2 {
				r.CacheStray["unexpected"]++
				return nil
			}
			t := r.CacheSlots[slot]
			if t == nil {
				t = &tally{}
				r.CacheSlots[slot] = t
			}
			t.add(fi)
			return nil
		}
		r.Legacy.add(fi)
		slot := strings.TrimSuffix(name, ".sbr") + " (SBRC1)"
		t := r.CacheSlots[slot]
		if t == nil {
			t = &tally{}
			r.CacheSlots[slot] = t
		}
		t.add(fi)
		r.SizeBuckets[bucket(fi.Size())]++
		*entries = append(*entries, p)
		if k, ok := sha(parts[1]); ok && samples != nil {
			if _, in := samples[k]; !in {
				r.CacheOrphan.add(fi)
			}
		}
		return nil
	})
}

// sampleZstd compresses n random cache entries one by one (as a per-entry
// codec would) at zstd's default level.
func sampleZstd(entries []string, n int) *zstdStat {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil
	}
	defer func() { _ = enc.Close() }()
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: seeded so a re-run samples the same entries
	rng.Shuffle(len(entries), func(i, j int) { entries[i], entries[j] = entries[j], entries[i] })
	if n > len(entries) {
		n = len(entries)
	}
	z := &zstdStat{}
	for _, p := range entries[:n] {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		z.Entries++
		z.Raw += int64(len(b))
		z.Level3 += int64(len(enc.EncodeAll(b, nil)))
	}
	if z.Level3 > 0 {
		z.Ratio = float64(z.Raw) / float64(z.Level3)
	}
	return z
}

// walkStore tallies store/<ab>/<cd>/<sha256>: sizes only, never contents.
func walkStore(dir string, samples map[[32]byte]struct{}, r *report) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error { //nolint:gosec // G703: the home is the operator's own -home flag
		if err != nil || d.IsDir() {
			return nil //nolint:nilerr // an unreadable entry is skipped; the walk goes on
		}
		fi, err := d.Info()
		if err != nil {
			return nil //nolint:nilerr // an unreadable entry is skipped; the walk goes on
		}
		r.Store.add(fi)
		if k, ok := sha(d.Name()); ok && samples != nil {
			if _, in := samples[k]; !in {
				r.StoreOrphan.add(fi)
			}
		}
		return nil
	})
}

func gib(n int64) string { return fmt.Sprintf("%.2f GiB", float64(n)/(1<<30)) }

func printText(r *report) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "home\t%s\t(%s, %d samples in index)\n", r.Home, r.Took, r.Samples)
	fmt.Fprintln(w, "\nHOME\tfiles\tlogical\tallocated")
	names := make([]string, 0, len(r.Files))
	for n := range r.Files {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return r.Files[names[i]].Allocated > r.Files[names[j]].Allocated })
	for _, n := range names {
		t := r.Files[n]
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", n, t.Files, gib(t.Bytes), gib(t.Allocated))
	}
	fmt.Fprintf(w, "\nCACHE SLOT\tfiles\tlogical\tallocated\t(%d sample dirs)\n", r.CacheDirs)
	slots := make([]string, 0, len(r.CacheSlots))
	for n := range r.CacheSlots {
		slots = append(slots, n)
	}
	sort.Strings(slots)
	for _, n := range slots {
		t := r.CacheSlots[n]
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", n, t.Files, gib(t.Bytes), gib(t.Allocated))
	}
	fmt.Fprintf(w, "packs (SBRC2, one per sample)\t%d\t%s\t%s\n", r.Packs.Files, gib(r.Packs.Bytes), gib(r.Packs.Allocated))
	fmt.Fprintf(w, "SBRC1 entries (cache prune removes)\t%d\t%s\t%s\n", r.Legacy.Files, gib(r.Legacy.Bytes), gib(r.Legacy.Allocated))
	fmt.Fprintf(w, "orphans (sample not in index)\t%d\t%s\t%s\n", r.CacheOrphan.Files, gib(r.CacheOrphan.Bytes), gib(r.CacheOrphan.Allocated))
	for k, v := range r.CacheStray {
		fmt.Fprintf(w, "stray %s\t%d\n", k, v)
	}
	fmt.Fprintln(w, "\nENTRY SIZE\tentries")
	bs := make([]string, 0, len(r.SizeBuckets))
	for b := range r.SizeBuckets {
		bs = append(bs, b)
	}
	sort.Strings(bs)
	for _, b := range bs {
		fmt.Fprintf(w, "%s\t%d\n", b[2:], r.SizeBuckets[b])
	}
	if z := r.Zstd; z != nil {
		fmt.Fprintf(w, "\nzstd (default level, per entry)\t%d entries\t%d → %d bytes\t%.1f×\n", z.Entries, z.Raw, z.Level3, z.Ratio)
	}
	if x := r.Index; x != nil {
		fmt.Fprintf(w, "\nINDEX\tschema %d\t%d keys\t%d lone keys\t%d postings\t%d free pages\n", x.Schema, x.Keys, x.Lone, x.Postings, x.Free)
		names := make([]string, 0, len(x.BTrees))
		for n := range x.BTrees {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool { return x.BTrees[names[i]] > x.BTrees[names[j]] })
		for _, n := range names {
			fmt.Fprintf(w, "  %s\t%.0f MiB\n", n, float64(x.BTrees[n])/(1<<20))
		}
	}
	fmt.Fprintf(w, "\nSTORE\t%d blobs\t%s\t%s\n", r.Store.Files, gib(r.Store.Bytes), gib(r.Store.Allocated))
	fmt.Fprintf(w, "store orphans (no sample row)\t%d\t%s\t%s\n", r.StoreOrphan.Files, gib(r.StoreOrphan.Bytes), gib(r.StoreOrphan.Allocated))
	for _, s := range r.Warnings {
		fmt.Fprintln(w, "warning:", s)
	}
	_ = w.Flush()
}
