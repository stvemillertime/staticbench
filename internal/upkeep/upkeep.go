// Package upkeep keeps the corpus index in step with the analyst's files
// while the app runs. The analyst: "I need a configuration
// menu that lets me see where my corpuses are located, the count/size of
// files in each. When they were last indexed, and the ability to select a
// folder where 'all new files' are ingested on the regular, whenever
// they're added. If I open a new file that has not been indexed, it must
// be indexed."
//
// Three things, all the pipeline `staticbench corpus ingest` and `corpus
// analyze` run, called from the app instead of the command line:
//
//   - Corpora: each corpus with where it is, its files and their size, and
//     when files were last added and last indexed.
//   - Sweep: a watched corpus's folder is walked for new and changed files
//     (the incremental ingest) and what it finds is analyzed. Any corpus
//     can be watched; "a folder for new files" is a corpus added for it.
//   - IndexFile: a file opened in the app that no corpus holds is stored
//     and registered in the corpus "opened", then analyzed, so its
//     evidence counts in every later pivot and prevalence.
//
// Samples are read, hashed and parsed, never run. Nothing here touches the
// UI: the app calls it from jobs.
package upkeep

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"staticbench/internal/analyze"
	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/index"
	"staticbench/internal/worker"
)

// Keeper runs the upkeep over one staticbench home.
type Keeper struct {
	DB       *index.DB
	Paths    config.Paths
	RuleSets *engine.RuleSets // the session's: compiled once, shared with the app
	Features adapters.FeatureOptions
	Now      func() time.Time
	// Pool runs a sweep's sniffing and analysis in scan workers
	// (internal/worker): nil runs them in this process.
	Pool *worker.Pool

	// mu makes passes take turns: an ingest or an analyze pass is one
	// writer over the index, and two would only wait on each other.
	mu sync.Mutex
	// dirs is each swept corpus's directory memo for the session (under
	// mu): a sweep after the first stats only the files of directories
	// whose time or entry count moved.
	dirs map[string]*corpus.DirMemo
}

func (k *Keeper) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// Corpora lists every corpus with its counts.
func (k *Keeper) Corpora(ctx context.Context) ([]index.CorpusStat, error) {
	return k.DB.CorpusStats(ctx)
}

// AddFolder registers dir as a new corpus named after it (made unique,
// and usable as a corpus name) with polarity pol, and returns its name.
// A folder that already is a corpus's root is that corpus.
func (k *Keeper) AddFolder(ctx context.Context, dir string, pol index.Polarity) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", errors.New("no folder given")
	}
	if strings.HasPrefix(dir, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, dir[2:])
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	cs, err := k.DB.Corpora(ctx)
	if err != nil {
		return "", err
	}
	taken := map[string]bool{}
	for _, c := range cs {
		if c.Root == abs {
			return c.Name, nil
		}
		taken[c.Name] = true
	}
	base := corpusName(filepath.Base(abs))
	name := base
	for i := 2; taken[name] || name == corpus.OpenedName; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	if _, err := corpus.Add(ctx, k.DB, k.Paths, name, pol, abs, k.now()); err != nil {
		return "", err
	}
	return name, nil
}

// corpusName turns a folder's name into a corpus name: lower-case
// letters, digits and dashes, starting with a letter.
func corpusName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if name == "" || name[0] < 'a' || name[0] > 'z' {
		name = "inbox-" + name
	}
	name = strings.Trim(name, "-")
	if !corpus.ValidName(name) {
		return "inbox"
	}
	return name
}

// Swept is what one corpus's sweep did.
type Swept struct {
	Corpus   string
	New      int // files added to the index
	Analyzed int // samples the engines read
	Errors   int
	Elapsed  time.Duration
}

func (s Swept) String() string {
	if s.New == 0 && s.Analyzed == 0 && s.Errors == 0 {
		return s.Corpus + ": nothing new"
	}
	out := fmt.Sprintf("%s: %d new files, %d indexed", s.Corpus, s.New, s.Analyzed)
	if s.Errors > 0 {
		out += fmt.Sprintf(", %d errors", s.Errors)
	}
	return out
}

// Sweep walks corpus name's folder for new and changed files, stores and
// registers them, and analyzes every sample of the corpus no engine has
// read. progress, when set, is told what is happening. A directory whose
// time and entry count are unchanged since the last completed sweep (in
// this session or an earlier one: index.db's source_dir rows) is trusted
// (corpus.DirMemo): a file rewritten in place there waits for
// `staticbench corpus ingest`.
func (k *Keeper) Sweep(ctx context.Context, name string, progress func(string)) (Swept, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	say := func(s string) {
		if progress != nil {
			progress(s)
		}
	}
	start := k.now()
	sw := Swept{Corpus: name}
	if name == corpus.OpenedName {
		return sw, errors.New("the corpus of opened files has no folder to walk")
	}
	say(name + ": looking for new files…")
	if k.dirs == nil {
		k.dirs = map[string]*corpus.DirMemo{}
	}
	c, err := k.DB.Corpus(ctx, name)
	if err != nil {
		return sw, err
	}
	memo := k.dirs[name]
	if memo == nil {
		// The last session's sweep left its directories in index.db.
		if memo, err = corpus.LoadDirMemo(ctx, k.DB, c.ID); err != nil {
			return sw, err
		}
		k.dirs[name] = memo
	}
	// The walk's garbage is handed back to the OS when the sweep ends: the
	// runtime would otherwise keep the pages it took for the rest of the
	// session (1.0 GB of arenas after one sweep of the real
	// goodware corpus).
	defer debug.FreeOSMemory()
	io := corpus.Options{Now: k.Now, Dirs: memo, Progress: func(s corpus.Stats) {
		say(fmt.Sprintf("%s: %d new files so far…", name, s.New+s.Known))
	}}
	if k.Pool != nil { // a nil *worker.Pool is not a nil Sniffer
		io.Pool = k.Pool
	}
	ist, err := corpus.Ingest(ctx, k.DB, k.Paths, name, io)
	sw.New, sw.Errors = ist.New+ist.Known, ist.Errors
	if err != nil {
		// A walk that did not complete trusts nothing it saw: the next
		// sweep starts from the last saved directories.
		delete(k.dirs, name)
		return sw, err
	}
	if err := memo.Save(ctx, k.DB, c.ID); err != nil {
		return sw, err
	}
	ast, err := k.analyze(ctx, name, say)
	sw.Analyzed = ast.Analyzed
	sw.Elapsed = k.now().Sub(start)
	return sw, err
}

// analyze runs the yara-x and features engines over the samples of corpus
// name that have not been read (the caller holds mu).
func (k *Keeper) analyze(ctx context.Context, name string, say func(string)) (analyze.Stats, error) {
	c, err := k.DB.Corpus(ctx, name)
	if err != nil {
		return analyze.Stats{}, err
	}
	// Nothing to read: no pass (a pass syncs the rule set and recomputes
	// prevalence, which is not free on a large index).
	if n, err := k.DB.Unindexed(ctx, c.ID); err != nil || n == 0 {
		return analyze.Stats{}, err
	}
	mo, err := yarax.New()
	if err != nil {
		mo = nil // native parsers only, as the command line falls back
	} else if cl, ok := mo.(interface{ Close() error }); ok {
		defer func() { _ = cl.Close() }()
	}
	specs, err := analyze.Engines([]string{adapters.SlotYara, adapters.SlotFeatures}, k.RuleSets, mo, k.Features)
	if err != nil {
		return analyze.Stats{}, err
	}
	say(name + ": indexing…")
	return analyze.Run(ctx, k.DB, k.Paths, analyze.Options{Pool: k.Pool,
		Corpus: name, Engines: specs, RuleSets: k.RuleSets, Now: k.Now,
		Progress: func(s analyze.Stats) { say(fmt.Sprintf("%s: %d indexed so far…", name, s.Analyzed)) },
	})
}

// IndexFile makes sure the file at path, whose bytes hash to sha, is in
// the index: a file no corpus holds is stored, registered in the corpus
// of opened files and analyzed. It reports whether it added the file.
func (k *Keeper) IndexFile(ctx context.Context, path string, sha evidence.BufferID) (added bool, err error) {
	if _, err := k.DB.SampleBySHA256(ctx, sha); err == nil {
		return false, nil
	} else if !errors.Is(err, index.ErrNotFound) {
		return false, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	data, closeFn, err := buffer.Map(abs)
	if err != nil {
		return false, err
	}
	defer func() { _ = closeFn() }()
	if len(data) == 0 {
		return false, nil // an empty file is not a sample
	}
	d, err := buffer.ComputeDigests(ctx, data, true)
	if err != nil {
		return false, err
	}
	if d.SHA256 != sha {
		return false, errors.New("the file changed since it was opened")
	}
	var fi evidence.FormatInfo
	if err := buffer.Guard(func() { fi = format.Sniff(data) }); err != nil {
		return false, err
	}
	store, err := corpus.OpenStore(k.Paths.Store)
	if err != nil {
		return false, err
	}
	if _, err := store.Put(abs, data, sha); err != nil {
		return false, err
	}
	now := k.now()
	err = k.DB.Write(ctx, func(tx *index.Tx) error {
		c, err := tx.EnsureCorpus(ctx, index.Corpus{Name: corpus.OpenedName, Polarity: index.Unknown, Root: string(filepath.Separator), Created: now})
		if err != nil {
			return err
		}
		gen, _, err := tx.BeginGeneration(ctx, "opened file", now)
		if err != nil {
			return err
		}
		id, _, err := tx.InsertSample(ctx, index.Sample{
			SHA256: sha, MD5: d.MD5[:], SHA1: d.SHA1[:], TLSH: d.TLSH, Size: int64(len(data)),
			Format: fi.Format, Arch: fi.Arch, Bits: fi.Bits, FirstSeen: now.Unix(), IngestedGen: gen,
		})
		if err != nil {
			return err
		}
		// The source is the path under the corpus's root, "/": joined
		// they are where the file was opened from.
		if _, err := tx.AddMembership(ctx, c, id, strings.TrimPrefix(filepath.ToSlash(abs), "/"), ""); err != nil {
			return err
		}
		return tx.FinishGeneration(ctx, gen, now)
	})
	if err != nil {
		return false, err
	}
	_, err = k.analyze(ctx, corpus.OpenedName, func(string) {})
	return true, err
}

// Health counts every corpus's health: the index's
// counts and the store stat'ed, as `staticbench corpus health` prints
// them. It writes nothing and takes no turn with the passes.
func (k *Keeper) Health(ctx context.Context) (corpus.HealthReport, error) {
	return corpus.Health(ctx, k.DB, corpus.ReadStore(k.Paths.Store), corpus.HealthOptions{Slots: analyze.EngineNames})
}

// RulesetsIndexed is when each rule set's matches were last indexed
// (ruleset.indexed_at), by name.
func (k *Keeper) RulesetsIndexed(ctx context.Context) (map[string]time.Time, error) {
	return k.DB.RulesetsIndexed(ctx)
}

// Reindex indexes prod's matches over every analyzed sample, as
// `staticbench corpus reindex` does: its rules are posted as
// yara:prod/<rule> and prevalence recomputed. progress, when set, is told
// how far it got.
func (k *Keeper) Reindex(ctx context.Context, progress func(string)) (analyze.Stats, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	specs, err := analyze.Engines([]string{adapters.SlotYara}, k.RuleSets, nil)
	if err != nil {
		return analyze.Stats{}, err
	}
	if progress != nil {
		progress("indexing the rules' matches…")
	}
	return analyze.Run(ctx, k.DB, k.Paths, analyze.Options{Pool: k.Pool,
		Engines: specs, RuleSets: k.RuleSets, Reindex: true, Now: k.Now,
		Progress: func(s analyze.Stats) {
			if progress != nil {
				progress(fmt.Sprintf("%d of %d samples scanned…", s.UpToDate+s.Analyzed, s.Samples))
			}
		},
	})
}
