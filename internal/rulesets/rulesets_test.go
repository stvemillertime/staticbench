package rulesets

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"staticbench/internal/engine/yarax"
	"staticbench/internal/index"
	"staticbench/testdata/gen"
)

var ctx = context.Background()

// hermeticGit keeps the user's git configuration out of the tests.
func hermeticGit(t *testing.T) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

// tricky is rulesrc's lexer fixture (source_test.go), compiled here.
const tricky = `import "pe"   // trailing comment
/* a comment with { braces } and "quotes" */
private rule helper_one { condition: filesize > 10 }

global rule g_size { condition: filesize < 50MB }
rule Wild_a { condition: true }
rule Wild_b { condition: Wild_a }

rule Tagged : tag1 tag2
{
  meta:
    note = "brace } in a string \" and an escaped quote {"
  strings:
    $re = /a\}b\/c{2}[}]/is   // regex with braces and an escaped slash
    $hex = { 4D 5A [2-4] ( 90 | CC ) ?? // comment inside hex
             00 }
    $txt = "x{y"
  condition:
    helper_one and $re and #hex > 0 and @txt[1] < filesize \ 2 and !txt[1] == 3 and
    pe.number_of_sections > 1 and 1 of (Wild_a, Wild_b) and any of ($*)
}
`

type fixture struct {
	rulesets, cache string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	hermeticGit(t)
	home := t.TempDir()
	fx := fixture{rulesets: filepath.Join(home, "rulesets"), cache: filepath.Join(home, "cache", "rules")}
	if _, err := EnsureProd(ctx, filepath.Join(fx.rulesets, ProdName)); err != nil {
		t.Fatal(err)
	}
	return fx
}

func (fx fixture) write(t *testing.T, set, rel, src string) {
	t.Helper()
	p := filepath.Join(fx.rulesets, set, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (fx fixture) compile(t *testing.T, set string) (*Compiled, error) {
	t.Helper()
	s, err := SetFor(fx.rulesets, set)
	if err != nil {
		t.Fatal(err)
	}
	src, err := Load(s, filepath.Join(fx.rulesets, ProdName, PreludeRel))
	if err != nil {
		t.Fatal(err)
	}
	return Compile(src, fx.cache)
}

func (fx fixture) mustCompile(t *testing.T, set string) *Compiled {
	t.Helper()
	c, err := fx.compile(t, set)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEnsureProd(t *testing.T) {
	hermeticGit(t)
	dir := filepath.Join(t.TempDir(), "rulesets", "prod")
	st, err := EnsureProd(ctx, dir)
	if err != nil || !st.RepoCreated || !st.WrotePrelude {
		t.Fatalf("EnsureProd = %+v, %v", st, err)
	}
	b, err := os.ReadFile(filepath.Join(dir, PreludeRel))
	if err != nil || string(b) != DefaultPrelude {
		t.Fatalf("prelude = %q, %v", b, err)
	}
	log, err := exec.Command("git", "-C", dir, "log", "--format=%an %s").Output()
	if err != nil || !strings.Contains(string(log), "staticbench prelude:") || strings.Count(string(log), "\n") != 1 {
		t.Fatalf("git log = %q, %v", log, err)
	}
	if out, _ := exec.Command("git", "-C", dir, "status", "--porcelain").Output(); len(out) != 0 {
		t.Fatalf("dirty after init: %s", out)
	}
	// A second call, and an edited prelude, are left alone.
	edited := DefaultPrelude + "private rule extra { condition: true }\n"
	if err := os.WriteFile(filepath.Join(dir, PreludeRel), []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = EnsureProd(ctx, dir)
	if err != nil || st.RepoCreated || st.WrotePrelude {
		t.Fatalf("second EnsureProd = %+v, %v", st, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, PreludeRel)); string(b) != edited {
		t.Fatal("existing prelude overwritten")
	}
}

func TestDefaultPreludeImports(t *testing.T) {
	imps, err := PreludeImports(DefaultPrelude)
	if err != nil || strings.Join(imps, ",") != "pe,elf,macho,dotnet,math,hash,time" {
		t.Fatalf("PreludeImports = %v, %v", imps, err)
	}
}

// TestDiscover: prod and drafts are the folders of rules; no other folder
// under rulesets/ is a rule set.
func TestDiscover(t *testing.T) {
	fx := newFixture(t)
	for _, d := range []string{"drafts", "vendor-x", ".hidden", "bad name"} {
		if err := os.MkdirAll(filepath.Join(fx.rulesets, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sets, err := Discover(fx.rulesets)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range sets {
		got = append(got, s.Name+"="+s.Role+"/"+s.Status())
	}
	if want := "drafts=drafts/draft prod=prod/published"; strings.Join(got, " ") != want {
		t.Fatalf("Discover = %v, want %s", got, want)
	}
	if err := os.RemoveAll(filepath.Join(fx.rulesets, "drafts")); err != nil {
		t.Fatal(err)
	}
	if sets, err := Discover(fx.rulesets); err != nil || len(sets) != 1 || sets[0].Name != ProdName {
		t.Fatalf("without drafts: %v, %v", sets, err)
	}
}

func TestCompileStripsImportsAndScans(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "prod", "loaderx/a.yar", "import \"pe\"\nimport \"lnk\"\n\nrule Loader_PE { condition: is_pe and pe.number_of_sections > 0 }\n")
	fx.write(t, "prod", "b.yara", strings.Replace(tricky, `import "pe"`, "", 1))
	fx.write(t, "prod", "_global/ignored.yar", "this is not compiled")
	fx.write(t, "prod", "capa/x.yar", "nor is this")
	fx.write(t, "prod", "notes.txt", "rule NotARuleFile { condition: true }")
	c := fx.mustCompile(t, "prod")
	if len(c.Files) != 2 || c.Files[0].Rel != "b.yara" || c.Files[1].Rel != "loaderx/a.yar" {
		t.Fatalf("files = %v", c.Files)
	}
	if len(c.Notes) != 2 || c.Notes[0].Line != 1 || !strings.Contains(c.Notes[0].Text, "the prelude imports pe") ||
		!strings.Contains(c.Notes[1].Text, "lnk is not imported by the prelude") {
		t.Fatalf("notes = %v", c.Notes)
	}
	pool := NewPool(c.Yara, 0, 0)
	defer pool.Close()
	m, err := pool.Scan(ctx, gen.PE())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range m {
		got[r.Namespace()+":"+r.Identifier()] = true
	}
	if !got["prod:Loader_PE"] || !got["prod:Wild_a"] || got["prod:helper_one"] {
		t.Fatalf("matches = %v", got)
	}
}

func TestCompileErrorsKeepFileAndLine(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "prod", "ok.yar", "rule Fine { condition: true }\n")
	fx.write(t, "prod", "bad.yar", "import \"pe\"\n\nrule Broken { condition: is_pe and nope }\n")
	_, err := fx.compile(t, "prod")
	var ce *CompileError
	if !errors.As(err, &ce) || len(ce.Errors) != 1 || ce.Errors[0].File != "bad.yar" || ce.Errors[0].Line != 3 {
		t.Fatalf("err = %#v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(fx.cache, "prod")); len(ents) != 0 {
		t.Fatalf("cache written for a failed compile: %v", ents)
	}
}

func TestCompileCache(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "prod", "a.yar", "rule A { strings: $a = \"abcdefgh\" condition: $a }\n")
	c1 := fx.mustCompile(t, "prod")
	if c1.Cached {
		t.Fatal("first compile came from the cache")
	}
	c2 := fx.mustCompile(t, "prod")
	if !c2.Cached || c2.Key != c1.Key || c2.Yara.Count() != c1.Yara.Count() {
		t.Fatalf("second compile: cached %v, key equal %v", c2.Cached, c2.Key == c1.Key)
	}
	rulesPath, _ := cachePaths(fx.cache, c1.Source)
	// Any source edit is a new key; the old entry is pruned.
	fx.write(t, "prod", "a.yar", "rule A { strings: $a = \"abcdefgh\" condition: $a }\n// edited\n")
	c3 := fx.mustCompile(t, "prod")
	if c3.Cached || c3.Key == c1.Key {
		t.Fatal("edit did not invalidate")
	}
	if _, err := os.Stat(rulesPath); !os.IsNotExist(err) {
		t.Fatalf("old cache entry kept: %v", err)
	}
	// A prelude edit, an added file and a YARA-X version change are new keys too.
	k := c3.Key
	fx.write(t, "prod", "z.yar", "rule Z { condition: false }\n")
	if c := fx.mustCompile(t, "prod"); c.Key == k {
		t.Fatal("added file kept the key")
	}
	if CacheKey("1.24.0", "prod", c3.Prelude.Raw, c3.Files) == CacheKey(yarax.Version, "prod", c3.Prelude.Raw, c3.Files) {
		t.Fatal("YARA-X version not in the key")
	}
	if CacheKey(yarax.Version, "drafts", c3.Prelude.Raw, c3.Files) == CacheKey(yarax.Version, "prod", c3.Prelude.Raw, c3.Files) {
		t.Fatal("namespace not in the key")
	}
	// A corrupt entry is recompiled and rewritten.
	c5 := fx.mustCompile(t, "prod")
	rp, _ := cachePaths(fx.cache, c5.Source)
	if err := os.WriteFile(rp, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := fx.mustCompile(t, "prod"); c.Cached {
		t.Fatal("corrupt cache entry was used")
	}
	if c := fx.mustCompile(t, "prod"); !c.Cached {
		t.Fatal("rewritten entry not used")
	}
}

func TestSourceHashes(t *testing.T) {
	fx := newFixture(t)
	fx.write(t, "prod", "a.yar", `
private rule Local { condition: filesize > 0 }
rule UsesHelper { condition: is_pe }
rule UsesLocal { condition: Local }
rule Plain { strings: $a = "abcdefgh" condition: $a }
rule Fam_1 { condition: false }
rule UsesWild { condition: 1 of (Fam_1) }
`)
	hashes := func() map[string][32]byte {
		c := fx.mustCompile(t, "prod")
		m := map[string][32]byte{}
		for _, r := range c.Rules {
			m[r.Name] = r.SourceHash
		}
		return m
	}
	h0 := hashes()
	if len(h0) != 6 {
		t.Fatalf("rules = %v", h0)
	}
	changed := func(a, b map[string][32]byte) string {
		var out []string
		for _, n := range []string{"Local", "UsesHelper", "UsesLocal", "Plain", "Fam_1", "Fam_2", "UsesWild"} {
			if a[n] != b[n] {
				out = append(out, n)
			}
		}
		return strings.Join(out, ",")
	}
	// Whitespace and comments change nothing.
	src, _ := os.ReadFile(filepath.Join(fx.rulesets, "prod", "a.yar"))
	fx.write(t, "prod", "a.yar", "// header\n"+strings.ReplaceAll(string(src), " { ", " {\n  "))
	if d := changed(h0, hashes()); d != "" {
		t.Fatalf("layout change moved %s", d)
	}
	// A meta section, a tag and a comment change nothing either.
	cur, _ := os.ReadFile(filepath.Join(fx.rulesets, "prod", "a.yar"))
	fx.write(t, "prod", "a.yar", strings.Replace(string(cur), "rule Plain {\n  strings:",
		"rule Plain : tagged {\n  meta:\n    author = \"me\" // who\n    version = 2\n  strings:", 1))
	if now, _ := os.ReadFile(filepath.Join(fx.rulesets, "prod", "a.yar")); !strings.Contains(string(now), "author") {
		t.Fatalf("meta not written:\n%s", now)
	}
	if d := changed(h0, hashes()); d != "" {
		t.Fatalf("meta change moved %s", d)
	}
	// A helper edit reaches its users; a new wildcard member reaches UsesWild.
	prelude := filepath.Join(fx.rulesets, "prod", PreludeRel)
	if err := os.WriteFile(prelude, []byte(strings.Replace(DefaultPrelude, "uint16(0) == 0x5A4D and ", "uint16(0) == 0x5A4D and filesize > 64 and ", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	h1 := hashes()
	if d := changed(h0, h1); d != "UsesHelper" {
		t.Fatalf("is_pe edit moved %q", d)
	}
	fx.write(t, "prod", "a.yar", strings.Replace(string(src), "rule Fam_1 { condition: false }", "rule Fam_1 { condition: filesize == 0 }", 1))
	h2 := hashes()
	if d := changed(h1, h2); d != "Fam_1,UsesWild" {
		t.Fatalf("Fam_1 edit moved %q", d)
	}
	fx.write(t, "prod", "b.yar", "rule Fam_2 { condition: false }\n")
	h2 = hashes()
	// A global rule is a change to every rule.
	fx.write(t, "prod", "c.yar", "global rule SizeCap { condition: filesize < 50MB }\n")
	h3 := hashes()
	if d := changed(h2, h3); d != "Local,UsesHelper,UsesLocal,Plain,Fam_1,Fam_2,UsesWild" {
		t.Fatalf("global rule moved %q", d)
	}
}

func openDB(t *testing.T) *index.DB {
	t.Helper()
	db, err := index.Open(ctx, filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSync(t *testing.T) {
	fx := newFixture(t)
	db := openDB(t)
	fx.write(t, "prod", "a.yar", "private rule P { condition: true }\nrule A { condition: P }\nrule B { condition: false }\nrule C { condition: false }\n")
	sync := func(set string) SyncReport {
		t.Helper()
		rep, err := Sync(ctx, db, fx.mustCompile(t, set))
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	rep := sync("prod")
	if strings.Join(rep.Added, ",") != "A,B,C" || rep.Unchanged != 0 || len(rep.Deleted) != 0 {
		t.Fatalf("first sync %+v", rep)
	}
	rs, err := db.RulesetByName(ctx, "prod")
	if err != nil || rs.Role != index.RoleProd || len(rs.CompiledHash) != 32 {
		t.Fatalf("ruleset row %+v, %v", rs, err)
	}
	if rep := sync("prod"); rep.Unchanged != 3 || len(rep.Added)+len(rep.Changed)+len(rep.Deleted) != 0 {
		t.Fatalf("resync %+v", rep)
	}
	// A row an older build wrote holds the hash of the whole text. It is
	// taken over, indexed or not, and the rule is not "changed".
	legacy := map[string][32]byte{}
	for _, r := range fx.mustCompile(t, "prod").Rules {
		legacy[r.Name] = r.LegacyHash
		if r.LegacyHash == r.SourceHash {
			t.Fatalf("%s: the legacy hash is the source hash", r.Name)
		}
	}
	if err := db.Write(ctx, func(tx *index.Tx) error {
		rows, err := tx.RulesOf(ctx, rs.ID)
		if err != nil {
			return err
		}
		for name, r := range rows {
			h := legacy[name]
			r.SourceHash = h[:]
			if err := tx.UpsertRule(ctx, rs.ID, r); err != nil {
				return err
			}
		}
		// A and B were indexed under the old hash; C never was.
		if err := tx.MarkRuleIndexed(ctx, "prod", "A"); err != nil {
			return err
		}
		return tx.MarkRuleIndexed(ctx, "prod", "B")
	}); err != nil {
		t.Fatal(err)
	}
	if rep := sync("prod"); rep.Unchanged != 3 || len(rep.Added)+len(rep.Changed)+len(rep.Deleted) != 0 {
		t.Fatalf("hand-over sync %+v", rep)
	}
	if err := db.Write(ctx, func(tx *index.Tx) error {
		n, err := tx.ChangedRules(ctx, "prod")
		if err == nil && n != 1 {
			t.Errorf("after the hand-over %d rules are not indexed, want 1 (C)", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Edit P (A's helper), delete C.
	fx.write(t, "prod", "a.yar", "private rule P { condition: filesize > 1 }\nrule A { condition: P }\nrule B { condition: false }\n")
	rep = sync("prod")
	if strings.Join(rep.Changed, ",") != "A" || strings.Join(rep.Deleted, ",") != "C" || rep.Unchanged != 1 || rep.OrphanKeys != 1 || rep.OrphanPosted != 0 {
		t.Fatalf("edit sync %+v", rep)
	}
	// Re-adding C reuses its key, so it is no longer an orphan.
	fx.write(t, "prod", "c.yar", "rule C { condition: true }\n")
	if rep := sync("prod"); strings.Join(rep.Added, ",") != "C" || rep.OrphanKeys != 0 {
		t.Fatalf("re-add sync %+v", rep)
	}
	// Drafts get their own rows, with status draft, and may reuse names.
	if err := os.MkdirAll(filepath.Join(fx.rulesets, "drafts"), 0o700); err != nil {
		t.Fatal(err)
	}
	fx.write(t, "drafts", "d.yar", "rule A { condition: is_elf }\n")
	if rep := sync("drafts"); strings.Join(rep.Added, ",") != "A" {
		t.Fatalf("drafts sync %+v", rep)
	}
	rd, _ := db.RulesetByName(ctx, "drafts")
	var statuses []string
	if err := db.Write(ctx, func(tx *index.Tx) error {
		for _, id := range []int64{rs.ID, rd.ID} {
			rows, err := tx.RulesOf(ctx, id)
			if err != nil {
				return err
			}
			statuses = append(statuses, rows["A"].Status)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(statuses, ",") != "published,draft" {
		t.Fatalf("statuses %v", statuses)
	}
}

func TestPoolConcurrent(t *testing.T) {
	fx := newFixture(t)
	for _, f := range gen.Rules(300, 100, 7) {
		fx.write(t, "prod", f.Name, f.Src)
	}
	c := fx.mustCompile(t, "prod")
	if len(c.Rules) != 300 {
		t.Fatalf("%d rules", len(c.Rules))
	}
	pe := gen.SizedPE(256<<10, 3, gen.Imports("KERNEL32.dll", "VirtualAlloc"))
	pool := NewPool(c.Yara, 4, 0)
	want, err := pool.Scan(ctx, pe)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) != 6 { // every 50th rule
		t.Fatalf("%d matches, want 6", len(want))
	}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for range 32 {
		wg.Go(func() {
			for range 5 {
				m, err := pool.Scan(ctx, pe)
				if err == nil && len(m) != len(want) {
					err = errors.New("different match count")
				}
				if err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if n := len(pool.idle); n > 4 {
		t.Fatalf("%d idle scanners, cap 4", n)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := pool.Scan(cctx, pe); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled scan: %v", err)
	}
	pool.Close()
	// Idle scanners were destroyed; a new Scan finds none and may not make one.
	if _, err := pool.Scan(ctx, pe); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("scan after close: %v", err)
	}
}

// TestPreludeFeatureModules pins what reusing the prod scan for module
// outputs would still miss with the default prelude.
func TestPreludeFeatureModules(t *testing.T) {
	imps, err := PreludeImports(DefaultPrelude)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(yarax.MissingFeatureModules(imps), ","); got != "dex,lnk" {
		t.Fatalf("MissingFeatureModules(default prelude) = %s", got)
	}
}

func TestGenRulesStable(t *testing.T) {
	a, b := gen.Rules(25, 10, 3), gen.Rules(25, 10, 3)
	if len(a) != 3 || a[2].Name != "gen/r0002.yar" || a[0].Src != b[0].Src || a[2].Src != b[2].Src {
		t.Fatalf("gen.Rules not stable: %d files", len(a))
	}
	if strings.Count(a[2].Src, "rule SB_Gen_") != 5 || !strings.Contains(a[2].Src, "rule "+gen.RuleName(24)+" ") {
		t.Fatal("gen.Rules split wrong")
	}
}

// TestSyncDropsDraftKeys: a draft that left drafts (published, discarded)
// leaves no yara:drafts/<rule> key behind. Nothing indexes drafts, so no
// reindex would ever drop it; prod's orphan keys still wait for one,
// with their postings.
func TestSyncDropsDraftKeys(t *testing.T) {
	fx := newFixture(t)
	db := openDB(t)
	fx.write(t, "prod", "a.yar", "rule A { condition: true }\nrule B { condition: false }\n")
	fx.write(t, "drafts", "d.yar", "rule D { condition: true }\nrule E { condition: false }\n")
	sync := func(set string) SyncReport {
		t.Helper()
		rep, err := Sync(ctx, db, fx.mustCompile(t, set))
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	sync("prod")
	sync("drafts")
	fx.write(t, "prod", "a.yar", "rule A { condition: true }\n")
	fx.write(t, "drafts", "d.yar", "rule D { condition: true }\n")
	if rep := sync("prod"); rep.OrphanKeys != 1 {
		t.Errorf("prod: %+v", rep) // yara:prod/B, until a reindex
	}
	// OrphanKeys counts the set's keys no rule row explains: E's is gone.
	if rep := sync("drafts"); rep.OrphanKeys != 0 || strings.Join(rep.Deleted, ",") != "E" {
		t.Errorf("drafts: %+v", rep)
	}
}
