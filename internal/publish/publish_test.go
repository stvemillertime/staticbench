package publish

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	yara_x "github.com/VirusTotal/yara-x/go"
	_ "github.com/mattn/go-sqlite3"

	"staticbench/internal/abdiff"
	"staticbench/internal/analyze"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/engine"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/testdata/gen"
)

var now = time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)

type env struct {
	paths config.Paths
	db    *index.DB
	raw   *sql.DB
	m     *gen.Manifest
	rs    *engine.RuleSets
	store *corpus.Store
	home  *Home
	prod  string
}

// setup is a generated corpus, ingested, with prod holding one published
// rule (Pub_Alpha) and indexed completely.
func setup(t *testing.T) *env {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv(config.EnvHome, t.TempDir())
	paths, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := index.Open(ctx, paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	raw, err := sql.Open("sqlite3", "file:"+paths.Index+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "corpus"), 1)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{paths: paths, db: db, raw: raw, m: m, prod: filepath.Join(paths.Rulesets, rulesets.ProdName)}
	if _, err := rulesets.EnsureProd(ctx, e.prod); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		pol  index.Polarity
	}{{"malware", index.Mal}, {"goodware", index.Good}} {
		if _, err := corpus.Add(ctx, db, paths, c.name, c.pol, filepath.Join(m.Dir, string(c.pol)), now); err != nil {
			t.Fatal(err)
		}
		if _, err := corpus.Ingest(ctx, db, paths, c.name, corpus.Options{Now: func() time.Time { return now }}); err != nil {
			t.Fatal(err)
		}
	}
	if e.store, err = corpus.OpenStore(paths.Store); err != nil {
		t.Fatal(err)
	}
	e.rs = engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, 0)
	t.Cleanup(e.rs.Close)
	e.write(t, "prod/alpha/Pub_Alpha.yar", rule("Pub_Alpha", "alpha", "published", 1, "sbgen/alpha/marker"))
	if _, err := rulesets.Commit(ctx, e.prod, "publish: Pub_Alpha v1", "alpha/Pub_Alpha.yar"); err != nil {
		t.Fatal(err)
	}
	e.analyze(t)
	e.home = &Home{Rulesets: paths.Rulesets, Compiled: paths.Compiled, Cache: paths.Cache, DB: db, Store: e.store,
		RuleSets: e.rs, Now: func() time.Time { return now }}
	return e
}

func (e *env) analyze(t *testing.T) analyze.Stats {
	t.Helper()
	specs, err := analyze.Engines([]string{analyze.SlotYara}, e.rs, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := analyze.Run(context.Background(), e.db, e.paths, analyze.Options{Engines: specs, RuleSets: e.rs, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func rule(name, strain, status string, version int, needle string) string {
	return "// Saved by the staticbench rule wizard. No imports: the prelude supplies them.\n" +
		"rule " + name + " : tagx\n{\n    meta:\n        author = \"t\"\n        description = \"a test rule for " + strain + "\"\n" +
		"        version = " + itoa(version) + "\n        modified = \"\"\n" +
		"        case = \"abcd1234\"\n        status = \"" + status + "\"\n        ttp = \"T1055, T1027\"\n" +
		"    strings:\n        $m = \"" + needle + "\"\n    condition:\n        is_pe and $m\n}\n"
}

func itoa(n int) string { return strconv.Itoa(n) }

func (e *env) write(t *testing.T, rel, text string) string {
	t.Helper()
	p := filepath.Join(e.paths.Rulesets, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *env) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.raw.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

// strainSHA is a malware sample of the strain.
func (e *env) strainSHA(strain string) string {
	for _, f := range e.m.Files {
		if f.Strain == strain {
			return f.SHA256
		}
	}
	return ""
}

// wantMatches counts the distinct PE samples whose bytes hold needle.
func (e *env) wantMatches(t *testing.T, needle string) int {
	t.Helper()
	seen := map[string]bool{}
	for _, f := range e.m.Files {
		if f.Size == 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(e.m.Dir, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(needle)) && bytes.HasPrefix(b, []byte("MZ")) {
			seen[f.SHA256] = true
		}
	}
	return len(seen)
}

// draft writes a draft with its test file and history, in a subfolder
// of drafts named after the strain it is for (a rule keeps its folder
// when it is published).
func (e *env) draft(t *testing.T, name, strain, needle string, goals ...string) {
	t.Helper()
	p := e.write(t, "drafts/"+strain+"/"+name+".yar", rule(name, strain, "draft", 1, needle))
	spec := ruletest.Spec{Goals: goals, Match: []ruletest.Ref{{SHA256: e.strainSHA(strain), Note: "written from"}}}
	if _, err := ruletest.SaveSpec(ruletest.TestPath(p, name), name, spec); err != nil {
		t.Fatal(err)
	}
	d := abdiff.Decision{Date: "2026-11-13", Kept: "B", Summary: "TP +3", Dropped: []abdiff.Dropped{{Label: "A", Text: "rule x {\n condition: true\n}"}}}
	if _, err := abdiff.SaveHistory(abdiff.HistoryPath(p, name), name, []abdiff.Decision{d}); err != nil {
		t.Fatal(err)
	}
}

// postings is the samples a key is posted on.
func (e *env) postings(t *testing.T, key string) []int64 {
	t.Helper()
	rows, err := e.raw.Query(`SELECT p.sample_id FROM posting p JOIN evidence_key k ON k.id = p.key_id WHERE k.key = ? ORDER BY 1`, key)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

func gitLog(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := rulesets.Git(context.Background(), dir, append([]string{"log"}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPromoteReusesTestHits(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0", "tp_files >= 3")
	var stages []Stage
	var done int
	res, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, func(m tea.Msg) {
		switch m := m.(type) {
		case Progress:
			if len(stages) == 0 || stages[len(stages)-1] != m.Stage {
				stages = append(stages, m.Stage)
			}
		case Done:
			done++
		}
	})
	if err != nil {
		t.Fatalf("promote: %v (blocked: %v)", err, res.Blocked)
	}
	if done != 1 || !slices.Equal(stages, []Stage{StageRead, StageTest, StageWrite, StageCommit, StageIndex}) {
		t.Fatalf("stages %v, done %d", stages, done)
	}
	if !res.Published || res.Verdict != ruletest.Pass || res.Version != 1 || res.Prod != "bravo/MAL_Bravo.yar" || res.Case != "abcd1234" {
		t.Fatalf("result %+v", res)
	}
	// The rule, its test and history are in prod and committed; the draft is gone.
	b, err := os.ReadFile(filepath.Join(e.prod, "bravo", "MAL_Bravo.yar"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`status = "published"`, `modified = "2026-11-13"`, "version = 1", publishedHeader} {
		if !strings.Contains(string(b), want) {
			t.Errorf("prod rule lacks %q:\n%s", want, b)
		}
	}
	for _, rel := range []string{"drafts/bravo/MAL_Bravo.yar", "drafts/bravo/MAL_Bravo.test.toml", "drafts/bravo/MAL_Bravo.history.toml"} {
		if _, err := os.Stat(filepath.Join(e.paths.Rulesets, rel)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still exists", rel)
		}
	}
	if want := []string{"bravo/MAL_Bravo.history.toml", "bravo/MAL_Bravo.test.toml", "bravo/MAL_Bravo.yar"}; !slices.Equal(res.Files, want) {
		t.Errorf("files %v, want %v", res.Files, want)
	}
	msg := gitLog(t, e.prod, "-1", "--format=%B")
	for _, want := range []string{"publish: MAL_Bravo v1\n", "Case: abcd1234", "Metrics: TP 9 files, FP 0 files\n",
		"Goal: fp_files == 0 pass", "A/B history:", "- B kept over A on 2026-11-13: TP +3", "dropped A: 3 lines"} {
		if !strings.Contains(msg, want) {
			t.Errorf("commit message lacks %q:\n%s", want, msg)
		}
	}
	if st, _ := rulesets.Git(ctx, e.prod, "status", "--porcelain"); strings.TrimSpace(st) != "" {
		t.Errorf("prod not clean: %s", st)
	}
	// Indexed from the test's hits, and the set is fully indexed again.
	if !res.Reuse.Reused {
		t.Fatalf("hits not reused: %s", res.Reuse.Why)
	}
	ix := res.Index
	if ix == nil || res.IndexErr != "" || !ix.Indexed || ix.Scanned != 0 || ix.Posted != 9 || ix.Relabeled == 0 || ix.Prev.MalFiles != 9 {
		t.Fatalf("index %+v (%s)", ix, res.IndexErr)
	}
	if n := e.wantMatches(t, "sbgen/bravo/marker"); n != 9 {
		t.Fatalf("manifest has %d bravo PEs", n)
	}
	reused := e.postings(t, "yara:prod/MAL_Bravo")
	// A reindex finds nothing to do, and a full rescan agrees with the
	// postings the test produced.
	if st := e.analyze(t); st.Runs[analyze.SlotYara].Pending != 0 {
		t.Fatalf("reindex after publish rescanned %d samples", st.Runs[analyze.SlotYara].Pending)
	}
	if err := os.WriteFile(filepath.Join(e.prod, "zz.yar"), []byte("rule Z_Touch { condition: false }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := e.analyze(t); st.Runs[analyze.SlotYara].Pending == 0 {
		t.Fatal("a changed set did not rescan")
	}
	if got := e.postings(t, "yara:prod/MAL_Bravo"); !slices.Equal(got, reused) {
		t.Fatalf("full reindex posted %v, the test's hits %v", got, reused)
	}
	// The library shows it as passed, with its references and history.
	lib, err := e.home.Library(ctx)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(lib.Entries, func(en Entry) bool { return en.Rule == "MAL_Bravo" })
	if i < 0 {
		t.Fatalf("library %+v", lib.Entries)
	}
	en := lib.Entries[i]
	if en.State != StatePass || !slices.Equal(en.TTP, []string{"T1055", "T1027"}) || len(en.Decisions) != 1 ||
		!en.HasPrev || en.Prev.MalFiles != 9 || !strings.Contains(en.Commit, "publish: MAL_Bravo") {
		t.Fatalf("entry %+v", en)
	}
	if _, ok := en.Reference(); !ok {
		t.Error("no reference to open")
	}
}

func TestPromoteRescanAgrees(t *testing.T) {
	e := setup(t)
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	res, err := e.home.Promote(context.Background(), Request{Rule: "MAL_Bravo", ForceRescan: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Reuse.Reused || res.Index == nil || res.Index.Scanned == 0 || res.Index.Posted != 9 || !res.Index.Indexed {
		t.Fatalf("reuse %+v index %+v", res.Reuse, res.Index)
	}
}

func TestPromoteBlocked(t *testing.T) {
	e := setup(t)
	// Alpha's marker is in two goodware copies: fp_files == 0 fails.
	e.draft(t, "MAL_AlphaToo", "alpha", "sbgen/alpha/marker", "fp_files == 0")
	head := gitLog(t, e.prod, "-1", "--format=%H")
	res, err := e.home.Promote(context.Background(), Request{Rule: "MAL_AlphaToo"}, nil)
	if !errors.Is(err, ErrBlocked) || res.Published || len(res.Blocked) < 2 || res.Verdict != ruletest.Fail {
		t.Fatalf("err %v, result %+v", err, res)
	}
	if _, err := os.Stat(filepath.Join(e.prod, "alpha", "MAL_AlphaToo.yar")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a blocked rule reached prod")
	}
	if _, err := os.Stat(filepath.Join(e.paths.Rulesets, "drafts", "alpha", "MAL_AlphaToo.yar")); err != nil {
		t.Error("a blocked draft was removed")
	}
	if got := gitLog(t, e.prod, "-1", "--format=%H"); got != head {
		t.Error("a blocked promotion committed")
	}
	// A draft without a test file and no sample is blocked as untested.
	e.write(t, "drafts/charlie/MAL_C.yar", rule("MAL_C", "charlie", "draft", 1, "sbgen/charlie/marker"))
	res, err = e.home.Promote(context.Background(), Request{Rule: "MAL_C"}, nil)
	if !errors.Is(err, ErrBlocked) || res.Verdict != ruletest.Untested {
		t.Fatalf("untested: err %v, %+v", err, res)
	}
	// Unknown draft, bad name.
	if _, err := e.home.Promote(context.Background(), Request{Rule: "Nope"}, nil); err == nil || !strings.Contains(err.Error(), "no draft") {
		t.Errorf("missing draft: %v", err)
	}
	if _, err := e.home.Promote(context.Background(), Request{Rule: "../x"}, nil); err == nil {
		t.Error("a path as a rule name was accepted")
	}
}

func TestRepublishAndUnpublish(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	if _, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil); err != nil {
		t.Fatal(err)
	}
	// A new draft of the same rule matches less (only the wide marker is
	// absent from the ascii needle): version 2, the same history not repeated.
	e.draft(t, "MAL_Bravo", "bravo", "SBGEN-BRAVO-CFG", "fp_files == 0")
	res, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil)
	if err != nil {
		t.Fatalf("%v %v", err, res.Blocked)
	}
	if !res.Replaced || res.Version != 2 || res.History != 0 || !strings.HasPrefix(res.Message, "republish: MAL_Bravo v2") {
		t.Fatalf("republish %+v", res)
	}
	if ds, _ := abdiff.LoadHistory(filepath.Join(e.prod, "bravo", "MAL_Bravo.history.toml")); len(ds) != 1 {
		t.Errorf("history %d decisions", len(ds))
	}
	if !res.Reuse.Reused || res.Index.Matched != 9 || !res.Index.Indexed {
		t.Fatalf("republish index %+v %+v", res.Reuse, res.Index)
	}
	if n := strings.Count(gitLog(t, e.prod, "--format=%s", "--", "bravo/MAL_Bravo.yar"), "\n"); n != 2 {
		t.Errorf("rule history has %d commits", n)
	}

	// Unpublish: back to drafts with its files, dropped from the index.
	ur, err := e.home.Unpublish(ctx, "MAL_Bravo")
	if err != nil {
		t.Fatal(err)
	}
	if ur.Draft != "bravo/MAL_Bravo.yar" || ur.Commit == "" || ur.IndexErr != "" || ur.Index.Removed != 9 || !ur.Index.Indexed {
		t.Fatalf("unpublish %+v %+v", ur, ur.Index)
	}
	b, err := os.ReadFile(filepath.Join(e.paths.Rulesets, "drafts", "bravo", "MAL_Bravo.yar"))
	if err != nil || !strings.Contains(string(b), `status = "draft"`) || !strings.Contains(string(b), "version = 2") {
		t.Fatalf("draft back: %v\n%s", err, b)
	}
	for _, f := range []string{"MAL_Bravo.test.toml", "MAL_Bravo.history.toml"} {
		if _, err := os.Stat(filepath.Join(e.paths.Rulesets, "drafts", "bravo", f)); err != nil {
			t.Errorf("%s not moved back: %v", f, err)
		}
		if _, err := os.Stat(filepath.Join(e.prod, "bravo", f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left in prod", f)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM evidence_key WHERE key = 'yara:prod/MAL_Bravo'`); n != 0 {
		t.Errorf("key kept after unpublish")
	}
	if st := e.analyze(t); st.Runs[analyze.SlotYara].Pending != 0 {
		t.Errorf("unpublish left %d runs outdated", st.Runs[analyze.SlotYara].Pending)
	}
	if !strings.HasPrefix(gitLog(t, e.prod, "-1", "--format=%s"), "unpublish: MAL_Bravo v2") {
		t.Error("no unpublish commit")
	}
	if _, err := e.home.Unpublish(ctx, "MAL_Bravo"); err == nil {
		t.Error("unpublished twice")
	}
	// Publishing it again from the moved-back draft works.
	if _, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestTestAllAndStatus(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	if _, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil); err != nil {
		t.Fatal(err)
	}
	rep, err := e.home.TestAll(ctx, TestAllRequest{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Rules) != 2 || rep.Rule("MAL_Bravo").Verdict != ruletest.Pass || rep.Rule("Pub_Alpha").Verdict != ruletest.Untested {
		t.Fatalf("test all: %+v", rep.Rules)
	}
	lib, err := e.home.Library(ctx)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]State{}
	for _, en := range lib.Entries {
		states[en.Rule] = en.State
	}
	if states["MAL_Bravo"] != StatePass || states["Pub_Alpha"] != StateUntested {
		t.Fatalf("states %v", states)
	}
	// A prelude edit makes every status stale.
	pp := filepath.Join(e.prod, rulesets.PreludeRel)
	b, _ := os.ReadFile(pp)
	if err := os.WriteFile(pp, append(b, []byte("\n// edited\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	lib, _ = e.home.Library(ctx)
	for _, en := range lib.Entries {
		if en.Rule == "MAL_Bravo" && (en.State != StateStale || !strings.Contains(en.StateWhy, "prelude")) {
			t.Errorf("after a prelude edit: %s %s", en.State, en.StateWhy)
		}
	}
	// One rule by name; an unknown name is an error.
	if rep, err := e.home.TestAll(ctx, TestAllRequest{Rules: []string{"MAL_Bravo"}, NoCorpus: true}, nil); err != nil || len(rep.Rules) != 1 {
		t.Fatalf("one rule: %v", err)
	}
	if _, err := e.home.TestAll(ctx, TestAllRequest{Rules: []string{"Nope"}}, nil); err == nil {
		t.Error("unknown rule accepted")
	}
}

func TestExport(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	if _, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil); err != nil {
		t.Fatal(err)
	}
	// A private helper in prod that a published rule uses comes along.
	e.write(t, "prod/gamma/G.yar", "private rule g_helper { condition: pe.number_of_sections > 0 }\n"+
		"rule G_Uses { condition: is_pe_dll and g_helper and math.entropy(0, 16) >= 0 }\n")

	files, err := e.home.Export(ExportRequest{Standalone: true, WithTests: true})
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]string{}
	for _, f := range files {
		byPath[f.Path] = string(f.Data)
	}
	std := byPath["rules.yar"]
	for _, want := range []string{`import "pe"`, `import "math"`, "private rule is_pe ", "private rule is_pe_dll", "private rule g_helper", "rule G_Uses", "rule MAL_Bravo"} {
		if !strings.Contains(std, want) {
			t.Errorf("standalone lacks %q:\n%s", want, std)
		}
	}
	for _, not := range []string{`import "elf"`, "is_dotnet", "is_macho"} {
		if strings.Contains(std, not) {
			t.Errorf("standalone has unused %q", not)
		}
	}
	// It compiles on its own, imports and all, with no prelude.
	yr, err := yara_x.Compile(std)
	if err != nil {
		t.Fatalf("standalone does not compile: %v\n%s", err, std)
	}
	yr.Destroy()
	var man Manifest
	if err := json.Unmarshal([]byte(byPath["manifest.json"]), &man); err != nil {
		t.Fatal(err)
	}
	if len(man.Rules) != 3 || byPath["tests/MAL_Bravo.test.toml"] == "" {
		t.Fatalf("manifest %+v; files %v", man, slices.Collect(mapsKeys(byPath)))
	}
	for _, r := range man.Rules {
		if r.Name == "MAL_Bravo" && (len(r.References) != 1 || r.References[0].Expect != "match" || r.Status == nil || r.Status.Verdict != "pass") {
			t.Errorf("manifest rule %+v", r)
		}
	}

	// Not standalone: the prelude plus the rules in their files.
	files, err = e.home.Export(ExportRequest{Rules: []string{"G_Uses"}})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	if !slices.Equal(paths, []string{"_global/prelude.yar", "gamma/G.yar"}) {
		t.Fatalf("files %v", paths)
	}
	c, err := rulesets.CompileText("export", string(files[0].Data), string(files[1].Data))
	if err != nil {
		t.Fatal(err)
	}
	c.Yara.Destroy()
	if _, err := e.home.Export(ExportRequest{Rules: []string{"is_pe"}}); err == nil {
		t.Error("a prelude helper exported as a rule")
	}

	// Directory and tarball writers.
	dir := filepath.Join(t.TempDir(), "out")
	if err := WriteDir(dir, files); err != nil {
		t.Fatal(err)
	}
	if err := WriteDir(dir, files); err == nil {
		t.Error("wrote into a non-empty folder")
	}
	var tgz bytes.Buffer
	if err := WriteTarGz(&tgz, "export", files, now); err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(&tgz)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	n := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(h.Name, "export/") {
			t.Errorf("tar entry %s", h.Name)
		}
		n++
	}
	if n != 2 {
		t.Errorf("tar has %d entries", n)
	}
}

func mapsKeys(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func TestMetaRewrite(t *testing.T) {
	src := rule("R", "x", "draft", 3, "abc")
	out := setMeta(src, "published", 4, "2026-11-13")
	if !strings.Contains(out, `status = "published"`) || !strings.Contains(out, "version = 4") || !strings.Contains(out, `modified = "2026-11-13"`) {
		t.Fatal(out)
	}
	if metaVersion(out) != 4 || metaString(out, "case") != "abcd1234" {
		t.Fatal(metaVersion(out), metaString(out, "case"))
	}
	// Strings and condition are never touched, even with lookalike text.
	tricky := strings.Replace(src, `$m = "abc"`, "$m = \"x\"\n        $status = \"draft\"", 1)
	if got := setMeta(tricky, "published", 0, ""); !strings.Contains(got, `$status = "draft"`) {
		t.Fatal(got)
	}
}
