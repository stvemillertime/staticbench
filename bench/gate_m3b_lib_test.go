package bench

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/derive"
	"staticbench/internal/derive/archive"
	"staticbench/internal/derive/carve"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/index"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/similarity"
)

// The M3b gate's library passes: what the build left "to
// confirm at the gate" and a loop through the App does not answer. Each
// reads the real home (opt-in, STATICBENCH_GATE_M3B=1), maps samples
// read-only and parses them; nothing is executed and nothing is written.
//
//   - TestGateM3bFormats: every malware sample the M0 ingest left
//     "unknown" or "zip", sniffed again and read by the OLE, PDF, RTF and
//     ZIP parsers: errors, time, parts, features, whether
//     each part's recipe runs, VBA sources, ZIP methods and passwords,
//     and what sb.zip.entries.* would cost the index.
//   - TestGateM3bHashes: the similarity hashes over every malware PE:
//     how many keys the section hashes add, and
//     the .NET typelib GUID against YARA-X's dotnet module on real
//     assemblies that have one.

func realHome(t *testing.T) (config.Paths, *index.DB, *corpus.Store) {
	t.Helper()
	if os.Getenv(gateM3bEnv) != "1" {
		t.Skip("set " + gateM3bEnv + "=1 to run the M3b gate on the real home")
	}
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	db, err := index.Open(context.Background(), paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	st, err := corpus.OpenStore(paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	return paths, db, st
}

func (f *formatTally) inc(k string) {
	if f.extra == nil {
		f.extra = map[string]int{}
	}
	f.extra[k]++
}

func walkParts(ps []obj.Part, fn func(*obj.Part)) {
	for i := range ps {
		fn(&ps[i])
		walkParts(ps[i].Children, fn)
	}
}

// formatTally is what the formats pass counts for one sniffed format.
type formatTally struct {
	files, errs, panics, noFile int
	parts, features, anomalies  int
	recipes, recipeOK           int
	recipeErr                   map[string]int
	maxTime, sumTime            time.Duration
	slowest                     evidence.BufferID
	paths                       map[string]int
	examples                    []string
	extra                       map[string]int
}

func TestGateM3bFormats(t *testing.T) {
	_, db, st := realHome(t)
	ctx := context.Background()
	all, err := db.ScanTargets(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var targets []index.ScanTarget
	for _, s := range all {
		if s.Mal && (s.Format == "unknown" || s.Format == "zip") && s.Size <= 64<<20 {
			targets = append(targets, s)
		}
	}
	var mu sync.Mutex
	tally := map[string]*formatTally{}
	zipNames, zipCRCs := map[string]int{}, map[uint32]int{}
	zipFiles, zipEntries := 0, 0
	work := make(chan index.ScanTarget)
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := range work {
				data, closeFn, err := buffer.Map(st.Path(s.SHA256))
				if err != nil {
					continue
				}
				var (
					fm       string
					f        *obj.File
					perr     error
					took     time.Duration
					panicked bool
					local    = &formatTally{recipeErr: map[string]int{}, paths: map[string]int{}}
					names    []string
					crcs     []uint32
				)
				gerr := buffer.Guard(func() {
					defer func() {
						if r := recover(); r != nil {
							panicked = true
						}
					}()
					fm = format.Sniff(data).Format
					if fm != format.OLE && fm != format.PDF && fm != format.RTF && fm != format.Zip {
						fm = ""
						return
					}
					start := time.Now()
					f, perr = parsers.Document(data)
					took = time.Since(start)
					if f == nil {
						return
					}
					for _, ft := range f.Features {
						local.paths[ft.Path]++
					}
					parent := evidence.NewBuffer(s.SHA256, data, nil)
					tried := 0
					walkParts(f.Parts, func(p *obj.Part) {
						local.parts++
						if p.Recipe == "" || tried >= 12 {
							return
						}
						tried++
						local.recipes++
						b, err := derive.Run(context.Background(), parent, p.Recipe)
						if err != nil {
							msg := err.Error()
							if i := strings.LastIndex(msg, ": "); i >= 0 {
								msg = msg[i+2:]
							}
							local.recipeErr[clip(msg, 60)]++
							return
						}
						local.recipeOK++
						if strings.Contains(p.Recipe, "lznt1") {
							local.inc("vba modules decompressed")
							if bytes.Contains(b.Data, []byte("Attribute VB_")) {
								local.inc("vba sources with Attribute VB_")
							}
						}
					})
					if fm == format.Zip {
						if z, err := archive.Open(data); err == nil {
							enc := false
							for i := range z.Entries {
								e := &z.Entries[i]
								if e.Dir {
									continue
								}
								names, crcs = append(names, e.Name), append(crcs, e.CRC)
								local.inc("zip entries, method " + archive.MethodName(e.Method))
								if e.Encrypted {
									enc = true
									local.inc("zip entries, encrypted " + e.Scheme())
								}
							}
							if enc {
								local.inc("zip archives with encrypted members")
								var list [][]byte
								for _, p := range carve.DefaultPasswords {
									list = append(list, []byte(p))
								}
								if pw, ok := z.FindPassword(data, list, 64<<20); ok {
									local.inc("zip archives opened by the password list (" + string(pw) + ")")
								}
							}
						}
					}
				})
				_ = closeFn()
				if fm == "" && gerr == nil && !panicked {
					continue
				}
				key := fm
				if f != nil && f.Format != "" {
					key = f.Format
				}
				mu.Lock()
				tl := tally[key]
				if tl == nil {
					tl = &formatTally{recipeErr: map[string]int{}, paths: map[string]int{}}
					tally[key] = tl
				}
				tl.files++
				switch {
				case panicked || gerr != nil:
					tl.panics++
					tl.examples = append(tl.examples, "PANIC "+s.SHA256.String())
				case f == nil:
					tl.noFile++
				case perr != nil:
					tl.errs++
				}
				if f != nil {
					tl.features += len(f.Features)
					tl.anomalies += len(f.Anomalies)
				}
				tl.parts, tl.recipes, tl.recipeOK = tl.parts+local.parts, tl.recipes+local.recipes, tl.recipeOK+local.recipeOK
				for k, v := range local.recipeErr {
					tl.recipeErr[k] += v
				}
				for k, v := range local.paths {
					tl.paths[k] += v
				}
				for k, v := range local.extra {
					for range v {
						tl.inc(k)
					}
				}
				tl.sumTime += took
				if took > tl.maxTime {
					tl.maxTime, tl.slowest = took, s.SHA256
				}
				if len(tl.examples) < 3 && f != nil && perr == nil && len(f.Parts) > 3 {
					tl.examples = append(tl.examples, fmt.Sprintf("%s (%d B, %q)", s.SHA256, s.Size, clip(f.Title, 50)))
				}
				if len(names) > 0 {
					zipFiles++
					zipEntries += len(names)
					for _, n := range names {
						zipNames[n]++
					}
					for _, c := range crcs {
						zipCRCs[c]++
					}
				}
				mu.Unlock()
			}
		}()
	}
	for _, s := range targets {
		work <- s
	}
	close(work)
	wg.Wait()

	t.Logf("GATE M3b formats: %d malware samples the index calls unknown or zip, sniffed again", len(targets))
	keys := make([]string, 0, len(tally))
	for k := range tally {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		tl := tally[k]
		t.Logf("GATE M3b formats %-5s: %d files; %d parse errors (partial parse kept), %d with no parse, %d panics or faults; %d parts, %d features, %d anomalies; mean %v, max %v (%s); part recipes run %d of %d",
			k, tl.files, tl.errs, tl.noFile, tl.panics, tl.parts, tl.features, tl.anomalies,
			(tl.sumTime / time.Duration(max(1, tl.files))).Round(time.Microsecond), tl.maxTime.Round(time.Millisecond), pivotShort(tl.slowest), tl.recipeOK, tl.recipes)
		t.Logf("GATE M3b formats %-5s: recipe errors %v; %v", k, topN(tl.recipeErr, 6), topN(tl.extra, 16))
		t.Logf("GATE M3b formats %-5s: features by path %v", k, topN(tl.paths, 14))
		for _, e := range tl.examples {
			t.Logf("GATE M3b formats %-5s: for a look: %s", k, e)
		}
		if tl.panics > 0 {
			t.Errorf("%s: %d panics or faults", k, tl.panics)
		}
	}
	t.Logf("GATE M3b formats zip keys: %d archives with %d file entries: %d distinct names and %d distinct CRC-32s, so sb.zip.entries.name and .crc32 would add about %d keys and %d postings for the malware corpus's archives",
		zipFiles, zipEntries, len(zipNames), len(zipCRCs), len(zipNames)+len(zipCRCs), 2*zipEntries)
}

func topN(m map[string]int, n int) string {
	type kv struct {
		k string
		v int
	}
	var all []kv
	for k, v := range m {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v || all[i].v == all[j].v && all[i].k < all[j].k })
	var b strings.Builder
	for i, e := range all {
		if i == n {
			fmt.Fprintf(&b, " … %d more", len(all)-n)
			break
		}
		fmt.Fprintf(&b, " [%s: %d]", e.k, e.v)
	}
	if b.Len() == 0 {
		return "none"
	}
	return strings.TrimSpace(b.String())
}

var typelibLine = regexp.MustCompile(`(?m)^\s*typelib:\s*"?([^"\n]+)"?\s*$`)

func TestGateM3bHashes(t *testing.T) {
	_, db, st := realHome(t)
	ctx := context.Background()
	all, err := db.ScanTargets(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var targets []index.ScanTarget
	for _, s := range all {
		if s.Mal && s.Format == "pe" && s.Size <= 16<<20 {
			targets = append(targets, s)
		}
	}
	type typelib struct {
		sha  evidence.BufferID
		guid string
	}
	var (
		mu       sync.Mutex
		paths    = map[string]int{}
		distinct = map[string]map[string]struct{}{}
		libs     []typelib
		files    int
		sumTime  time.Duration
		maxTime  time.Duration
	)
	costly := []string{"sb.pe.sections.sha256", "sb.pe.sections.tlsh", "sb.pe.authentihash", "sb.pe.icon.dhash", "sb.dotnet.mvid", "sb.dotnet.typelib", "sb.go.build_id"}
	work := make(chan index.ScanTarget)
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := range work {
				data, closeFn, err := buffer.Map(st.Path(s.SHA256))
				if err != nil {
					continue
				}
				var f *obj.File
				_ = buffer.Guard(func() { f, _ = parsers.Parse(data) })
				start := time.Now()
				res, err := similarity.Features(ctx, data, f, similarity.Options{})
				took := time.Since(start)
				_ = closeFn()
				if err != nil {
					continue
				}
				mu.Lock()
				files++
				sumTime += took
				maxTime = max(maxTime, took)
				for _, ft := range res.Features {
					paths[ft.Path]++
					if slices.Contains(costly, ft.Path) {
						if distinct[ft.Path] == nil {
							distinct[ft.Path] = map[string]struct{}{}
						}
						distinct[ft.Path][ft.Value] = struct{}{}
					}
					if ft.Path == "sb.dotnet.typelib" {
						libs = append(libs, typelib{s.SHA256, ft.Value})
					}
				}
				mu.Unlock()
			}
		}()
	}
	for _, s := range targets {
		work <- s
	}
	close(work)
	wg.Wait()
	t.Logf("GATE M3b hashes: %d malware PEs; similarity features mean %v, max %v a file; features by path %v",
		files, (sumTime / time.Duration(max(1, files))).Round(time.Microsecond), maxTime.Round(time.Millisecond), topN(paths, 20))
	newKeys, postings := 0, 0
	for _, p := range costly {
		newKeys += len(distinct[p])
		postings += paths[p]
		t.Logf("GATE M3b hashes %-22s: %d values, %d distinct (%.0f%%)", p, paths[p], len(distinct[p]), 100*float64(len(distinct[p]))/float64(max(1, paths[p])))
	}
	t.Logf("GATE M3b hashes index cost: these paths add %d keys and %d postings for %d malware PEs (%.1f keys and %.1f postings a PE)",
		newKeys, postings, files, float64(newKeys)/float64(max(1, files)), float64(postings)/float64(max(1, files)))

	// The typelib GUID against YARA-X's dotnet module, on real assemblies.
	if _, err := exec.LookPath("yr"); err != nil {
		t.Log("GATE M3b hashes: yr not on PATH; the typelib is not compared")
		return
	}
	sort.Slice(libs, func(i, j int) bool { return libs[i].sha.String() < libs[j].sha.String() })
	same, differ, absent := 0, 0, 0
	for i, l := range libs {
		if i == 40 {
			break
		}
		// yr dump parses the file and prints the module's data; nothing is run.
		out, err := exec.CommandContext(ctx, "yr", "dump", "--no-colors", "--module", "dotnet", st.Path(l.sha)).Output()
		if err != nil {
			absent++
			continue
		}
		m := typelibLine.FindSubmatch(out)
		switch {
		case m == nil:
			absent++
			t.Logf("GATE M3b hashes typelib %s: sb.dotnet.typelib %q, YARA-X states none", pivotShort(l.sha), l.guid)
		case string(m[1]) == l.guid:
			same++
		default:
			differ++
			t.Logf("GATE M3b hashes typelib %s: sb.dotnet.typelib %q, dotnet.typelib %q", pivotShort(l.sha), l.guid, m[1])
		}
	}
	t.Logf("GATE M3b hashes typelib: %d assemblies with a GuidAttribute; of the first %d, YARA-X's dotnet.typelib is the same string for %d, another for %d, absent for %d",
		len(libs), min(40, len(libs)), same, differ, absent)
	if differ > 0 {
		t.Errorf("%d typelib GUIDs differ from YARA-X's", differ)
	}
}
