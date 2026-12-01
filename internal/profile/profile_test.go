package profile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
)

var bufA = evidence.BufferID{1}

func prevalence(mal, good int) *evidence.Prevalence {
	return &evidence.Prevalence{MalFiles: mal, GoodFiles: good, MalTotal: 1000, GoodTotal: 2000}
}

func rule(set, name string, p *evidence.Prevalence, meta map[string]string, nspans int) *session.Entry {
	k, _ := evidence.YaraKey(set, name)
	e := &session.Entry{Evidence: evidence.New(k, set, name)}
	e.Meta = meta
	if nspans > 0 {
		c := evidence.Evidence{Kind: evidence.KindYaraRule, Value: "$s"}
		for i := range nspans {
			c.Spans = append(c.Spans, evidence.Span{BufferID: bufA, Offset: int64(100 * (i + 1)), Length: 4})
		}
		e.Children = []evidence.Evidence{c}
	}
	if p != nil {
		e.Prevalence, e.Resolved = p, true
	}
	return e
}

func capaRule(name, ns string, p *evidence.Prevalence) *session.Entry {
	k, _ := evidence.CapaKey(name)
	e := &session.Entry{Evidence: evidence.New(k, "capa", name)}
	e.Meta = map[string]string{"namespace": ns}
	if p != nil {
		e.Prevalence, e.Resolved = p, true
	}
	return e
}

func feature(path, val string, p *evidence.Prevalence) *session.Entry {
	k, _ := evidence.FeatureKey(path, val)
	e := &session.Entry{Evidence: evidence.New(k, "pe", val)}
	if p != nil {
		e.Prevalence, e.Resolved = p, true
	}
	return e
}

func str(s string, c *chaff.Score, meta map[string]string) *session.Entry {
	k := evidence.StringKey(s)
	e := &session.Entry{Evidence: evidence.New(k, "strx", s)}
	e.Meta = meta
	e.Spans = []evidence.Span{{BufferID: bufA, Offset: 10, Length: int64(len(s))}}
	e.Chaff = c
	return e
}

func TestParseErrors(t *testing.T) {
	for _, tc := range []struct {
		src  string
		col  int
		want string
	}{
		{`good = 0`, 6, `"=" is not an operator`},
		{`good ==`, 8, `expected a value after "=="`},
		{`good == 0 and`, 14, "expected a condition"},
		{`(good == 0`, 11, `expected ")" to close the "(" at col 1`},
		{`good == 0)`, 10, `unmatched ")"`},
		{`good == 0 mal == 1`, 11, `expected "and" or "or"`},
		{`meta.tlp == "red`, 13, "unterminated string"},
		{`kind in []`, 10, "empty list"},
		{`kind in [yara_rule capa_rule]`, 20, `expected "," or "]"`},
		{`good == 5x`, 10, `unexpected "x" after number`},
		{`good @ 1`, 6, "unexpected character"},
		{`"upx" tags`, 7, `expected "in" after the value`},
		{`has 5`, 5, `expected a field after "has"`},
		{`value == "a\q"`, 12, `unknown escape`},
		{`good ! 0`, 6, `use "!=" or "not"`},
	} {
		_, err := Compile(tc.src)
		var qe *Error
		if !errors.As(err, &qe) {
			t.Errorf("%q: want a query error, got %v", tc.src, err)
			continue
		}
		if qe.Col() != tc.col || !strings.Contains(qe.Msg, tc.want) {
			t.Errorf("%q: got %v, want col %d %q", tc.src, err, tc.col, tc.want)
		}
		if !strings.HasPrefix(err.Error(), "col ") {
			t.Errorf("%q: error text %q has no column", tc.src, err)
		}
	}
	// The caret sits under the column, counted in characters.
	_, err := Compile(`value == "é" and goood == 1`)
	var qe *Error
	if !errors.As(err, &qe) || qe.Col() != 18 || !strings.Contains(qe.Msg, "did you mean good?") {
		t.Fatalf("got %v", err)
	}
	if lines := strings.Split(qe.Caret(), "\n"); len(lines) != 2 || lines[1] != strings.Repeat(" ", 17)+"^" {
		t.Errorf("caret %q", qe.Caret())
	}
}

func TestCompileErrors(t *testing.T) {
	for _, tc := range []struct{ src, want string }{
		{`kind == yara`, `unknown kind "yara"`},
		{`kind in [yara_rule, capa]`, `unknown kind "capa"`},
		{`good == "x"`, "number field"},
		{`good ~ 1`, "works on text"},
		{`value < "x"`, "use == != ~"},
		{`carted == 1`, "compare it with true or false"},
		{`carted < true`, "use == or !="},
		{`good`, `"good" is a number field: compare it`},
		{`value =~ "("`, "bad regular expression"},
		{`mal == 5d`, "not a duration"},
		{`"x" in good`, "needs a list or text field"},
		{`carted in [true]`, "boolean field"},
		{`nosuch == 1`, `unknown field "nosuch"`},
		{`flagged`, `"flagged" is gone with flags: use carted`}, // a profile saved before says what to write
	} {
		if _, err := Compile(tc.src); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: got %v, want %q", tc.src, err, tc.want)
		}
	}
}

func TestCanonicalString(t *testing.T) {
	for _, tc := range []struct{ src, want string }{
		{`good==0 AND mal<=50`, `good == 0 and mal <= 50`},
		{`a_x == 1 or b == 2 and c == 3`, `a_x == 1 or b == 2 and c == 3`},
		{`(good == 0 or mal > 1) and mal% == 1`, `(good == 0 or mal > 1) and mal% == 1`},
		{`not (good == 0 or carted)`, `not (good == 0 or carted)`},
		{`kind in [yara_rule,capa_rule]`, `kind in [yara_rule, capa_rule]`},
		{`'qak"bot' in tags`, `"qak\"bot" in tags`},
		{`meta.x == "a\tb"`, `meta.x == "a\tb"`},
		{`good% < .01`, `good% < .01`},
		{`mal >= 1_000`, `mal >= 1000`},
	} {
		n, err := Parse(tc.src)
		if err != nil {
			t.Fatalf("%q: %v", tc.src, err)
		}
		if got := n.String(); got != tc.want {
			t.Errorf("%q: got %q want %q", tc.src, got, tc.want)
		}
		again, err := Parse(n.String())
		if err != nil || again.String() != n.String() {
			t.Errorf("%q: does not re-parse to itself: %v %v", tc.src, again, err)
		}
	}
	if n, err := Parse("  \n "); n != nil || err != nil {
		t.Errorf("empty: %v %v", n, err)
	}
}

func TestEvaluate(t *testing.T) {
	carted := map[string]bool{}
	env := &Env{Buffer: bufA, Carted: func(k string) bool { return carted[k] }}
	qak := rule("prod", "Qak_Loader_A", prevalence(5, 0), map[string]string{"author": "smiller", "tlp": "amber", "tags": "loader hunt_x"}, 3)
	rc4 := rule("drafts", "Str_RC4", prevalence(41, 0), map[string]string{"tlp": "red"}, 0)
	api := rule("prod", "Susp_ApiHash", prevalence(88, 2), nil, 1)
	unres := rule("prod", "Pending", nil, nil, 0)
	anti := capaRule("check for VM", "anti-analysis/anti-vm/vm-detection", prevalence(9, 0))
	fsys := capaRule("write file", "host-interaction/file-system/write", prevalence(900, 1500))
	imp := feature("pe.imphash", "7d1c", prevalence(2, 0))
	ent := feature("pe.sections.entropy", "7.9", prevalence(3, 1))
	s1 := str("krnl32.dll", &chaff.Score{Verdict: chaff.Kept, Coverage: 0.31, HasCoverage: true}, map[string]string{"type": "static", "occurrences": "7"})
	s2 := str("KERNEL32", &chaff.Score{Verdict: chaff.ExactHit, Files: 412}, map[string]string{"type": "decoded"})
	s3 := str("unscored", nil, nil)
	// The same verdict as s2's on a string in the file as is: s2, a
	// decoded string, is never chaff to a filter.
	s4 := str("ntdll.dll", &chaff.Score{Verdict: chaff.ExactHit, Files: 900}, map[string]string{"type": "static"})
	carted[imp.Key] = true
	all := []*session.Entry{qak, rc4, api, unres, anti, fsys, imp, ent, s1, s2, s3, s4}
	names := func(src string) string {
		t.Helper()
		f, err := Compile(src)
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		var out []string
		for _, e := range all {
			if f.Match(e, env) {
				out = append(out, e.Value)
			}
		}
		return strings.Join(out, ",")
	}
	for _, tc := range []struct{ src, want string }{
		{``, "Qak_Loader_A,Str_RC4,Susp_ApiHash,Pending,check for VM,write file,7d1c,7.9,krnl32.dll,KERNEL32,unscored,ntdll.dll"},
		// The documented examples.
		{`kind in [yara_rule, capa_rule] and good == 0`, "Qak_Loader_A,Str_RC4,check for VM"},
		{`good == 0 and mal <= 20`, "Qak_Loader_A,check for VM,7d1c"},
		{`meta.tlp != "red" and meta.author ~ "sm*"`, "Qak_Loader_A"},
		{`ruleset == "prod"`, "Qak_Loader_A,Susp_ApiHash,Pending"},
		{`kind == capa_rule and namespace ~ "anti-analysis/*"`, "check for VM"},
		{`kind == capa_rule and not namespace ~ "host-interaction/file-system/*"`, "check for VM"},
		{`kind == feature and good% < 0.1`, "7d1c,7.9"},
		{`kind == string and meta.type == "decoded"`, "KERNEL32"},
		// Missing fields never match, whatever the operator.
		{`good != 0`, "Susp_ApiHash,write file,7.9"},
		{`not good == 0`, "Susp_ApiHash,Pending,write file,7.9,krnl32.dll,KERNEL32,unscored,ntdll.dll"},
		{`has meta.tlp`, "Qak_Loader_A,Str_RC4"},
		{`has tags and not tags ~ "hunt*"`, ""},
		{`tags == loader`, "Qak_Loader_A"},
		{`tags != loader`, ""},
		{`"RC4" in value`, "Str_RC4"},
		{`value =~ "^[A-Z]+32$"`, "KERNEL32"},
		{`value ~ "*loader?a"`, "Qak_Loader_A"},
		{`matches == 3`, "Qak_Loader_A"},
		{`matches == 7`, "krnl32.dll"},
		{`spans == 1 and kind == string`, "krnl32.dll,KERNEL32,unscored,ntdll.dll"},
		{`chaff`, "ntdll.dll"},
		{`not chaff and kind == string`, "krnl32.dll,KERNEL32,unscored"},
		{`gw_files == 412`, "KERNEL32"},
		{`gw_cov < 0.5`, "krnl32.dll"},
		{`carted`, "7d1c"},
		{`carted == false and kind == feature`, "7.9"},
		{`mal% <= 0.5`, "Qak_Loader_A,7d1c,7.9"},
		{`kind == capa_rule or good > 1 and mal > 80`, "Susp_ApiHash,check for VM,write file"},
		{`source == capa`, "check for VM,write file"},
		{`key == "yara:prod/Pending"`, "Pending"},
	} {
		if got := names(tc.src); got != tc.want {
			t.Errorf("%q:\n got  %s\n want %s", tc.src, got, tc.want)
		}
	}
}

func TestSort(t *testing.T) {
	a := rule("prod", "A", prevalence(5, 0), nil, 2)
	b := rule("prod", "B", prevalence(41, 0), nil, 0)
	c := rule("prod", "C", prevalence(88, 2), nil, 1)
	d := rule("prod", "D", nil, nil, 0)
	e := rule("prod", "E", prevalence(5, 0), nil, 0)
	got := func(s Sort, in ...*session.Entry) string {
		var out []string
		for _, x := range s.Apply(in, &Env{Buffer: bufA}) {
			out = append(out, x.Value)
		}
		return strings.Join(out, "")
	}
	if g := got(DefaultSort, d, c, a, b, e); g != "AEBCD" {
		t.Errorf("default sort: %s", g) // good asc, mal asc; unresolved last; A before E (input order)
	}
	s, err := ParseSort([]string{"mal desc", "name"})
	if err != nil {
		t.Fatal(err)
	}
	if g := got(s, d, c, a, b, e); g != "CBAED" {
		t.Errorf("mal desc: %s", g)
	}
	off, _ := ParseSort([]string{"offset asc"})
	if g := got(off, b, c, a); g != "CAB" {
		t.Errorf("offset: %s", g) // C and A both start at 100 (input order); B is file-level: last
	}
	for _, bad := range []string{"bogus asc", "good up", "", "good asc x"} {
		if _, err := ParseSort([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if s := (Sort{{"good", false}, {"mal", true}}).Strings(); strings.Join(s, ",") != "good asc,mal desc" {
		t.Errorf("strings: %v", s)
	}
}

// planExample is the documented saved profile, verbatim.
const planExample = `# ~/.staticbench/profiles/rare-mal.toml
name = "rare-mal"
description = "Rare in malware, absent from goodware, all engines"
filter = "good == 0 and mal <= 50 and not tags ~ \"hunt*\""
sort = ["good asc", "mal asc"]
rulesets = ["prod", "drafts"]    # which rule sets to evaluate at all
capa = true
features = true
strings = { min_len = 6, kinds = ["ascii", "wide", "decoded", "stack", "tight"] }
[thresholds]
rare_good_pct = 0.1   # below this, a value gets the ! marker
rare_mal_pct = 0.5
`

func TestDecodePlanExample(t *testing.T) {
	p, warn, err := Decode("rare-mal", []byte(planExample))
	if err != nil || len(warn) > 0 {
		t.Fatal(err, warn)
	}
	if p.Filter != `good == 0 and mal <= 50 and not tags ~ "hunt*"` || len(p.Sort) != 2 || len(p.Rulesets) != 2 ||
		!p.Capa || !p.Features || p.Strings.MinLen != 6 || len(p.Strings.Kinds) != 5 || p.Thresholds != (Thresholds{0.1, 0.5}) {
		t.Errorf("decoded %+v", p)
	}
	// Defaults, warnings and errors.
	p, warn, err = Decode("x", []byte(`filter = "carted"`+"\nfiltre = 1\ncapa = false\n"))
	if err != nil || p.Capa || !p.Features || p.Thresholds != DefaultThresholds || p.Name != "x" ||
		len(warn) != 1 || !strings.Contains(warn[0], `unknown key "filtre"`) {
		t.Errorf("%+v %v %v", p, warn, err)
	}
	if _, _, err := Decode("x", []byte(`filter = "good = 0"`)); err == nil || !strings.Contains(err.Error(), "col 6") ||
		!strings.Contains(err.Error(), "     ^") {
		t.Errorf("bad filter: %v", err)
	}
	for _, bad := range []string{`sort = ["x"]`, `strings = { kinds = ["utf8"] }`, `[thresholds]` + "\nrare_good_pct = -1", `filter = 5`, `strings = { min_len = -1 }`} {
		if _, _, err := Decode("x", []byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLoadDirAndSave(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("rare-mal.toml", strings.Replace(planExample, "mal <= 50", "mal <= 7", 1)) // replaces the built-in
	write("mine.toml", `filter = "carted"`)
	write("broken.toml", `filter = "good =="`)
	write("bad id!.toml", `filter = ""`)
	write("notes.txt", `x`)
	s := LoadDir(dir)
	if p, ok := s.Get("rare-mal"); !ok || p.Builtin || !strings.Contains(p.Filter, "mal <= 7") {
		t.Errorf("rare-mal: %+v", p)
	}
	if _, ok := s.Get("mine"); !ok {
		t.Error("mine not loaded")
	}
	if _, ok := s.Get("broken"); ok {
		t.Error("broken loaded")
	}
	if len(s.Problems) != 2 || !strings.Contains(strings.Join(s.Problems, "|"), "profile broken: filter: col 8") {
		t.Errorf("problems: %q", s.Problems)
	}
	var ids []string
	for _, p := range s.List() {
		ids = append(ids, p.ID)
	}
	if strings.Join(ids, ",") != "default,no-goodware,carted,mine,rare-mal" {
		t.Errorf("list order %v", ids) // built-ins first (rare-mal is now a file)
	}
	if s := LoadDir(filepath.Join(dir, "missing")); len(s.Problems) != 0 || len(s.List()) != len(Builtins()) {
		t.Errorf("missing dir: %v", s.Problems)
	}

	// Save round-trips through Decode, atomically, 0600.
	p, _ := s.Get("rare-mal")
	cp := *p
	cp.ID = "saved"
	path, err := Save(dir, &cp)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	data, _ := os.ReadFile(path)
	back, warn, err := Decode("saved", data)
	if err != nil || len(warn) > 0 || back.Filter != cp.Filter || strings.Join(back.Sort, ",") != strings.Join(cp.Sort, ",") ||
		back.Strings.MinLen != 6 || back.Thresholds != cp.Thresholds || !back.Capa {
		t.Errorf("round trip %+v %v %v\n%s", back, warn, err, data)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".profile-*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
	if _, err := Save(dir, &Profile{ID: "../x"}); err == nil {
		t.Error("saved a bad ID")
	}
}

func TestLens(t *testing.T) {
	set := NewSet()
	def, _ := set.Get(DefaultID)
	l, err := NewLens(def, nil)
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Buffer: bufA, Carted: func(k string) bool { return strings.HasSuffix(k, "=7d1c") }}
	qak := rule("prod", "Qak", prevalence(5, 0), nil, 1)
	draft := rule("drafts", "Draft", prevalence(5, 0), nil, 1)
	api := rule("prod", "Api", prevalence(900, 2), nil, 1)
	anti := capaRule("vm", "anti-analysis/x", prevalence(1, 0))
	imp := feature("pe.imphash", "7d1c", prevalence(2, 0))
	s1 := str("abc", nil, map[string]string{"type": "static", "encoding": evidence.EncUTF16LE})
	s2 := str("abcdefgh", nil, map[string]string{"type": "stack"})
	all := []*session.Entry{qak, draft, api, anti, imp, s1, s2}
	shown := func() string {
		kept, hidden := l.Apply(all, env)
		var out []string
		for _, e := range kept {
			out = append(out, e.Value)
		}
		return strings.Join(out, ",") + " | " + strings.Repeat("h", len(hidden))
	}
	if g := shown(); g != "vm,7d1c,Qak,Draft,Api,abc,abcdefgh | " {
		t.Errorf("default: %s", g) // every rule set: the drafts rule too
	}
	// "all" and "prod-only" are old names of what the default lists: there
	// is one rule set, so there is nothing to leave out.
	for _, id := range []string{"all", "prod-only"} {
		if p, ok := set.Get(id); !ok || p != def || def.Label() != "all" {
			t.Errorf("%s: %v %v", id, p, ok)
		}
	}
	for _, p := range set.List() {
		if p.Label() == "prod only" {
			t.Error("prod only is still offered")
		}
	}
	if err := l.Use(def); err != nil {
		t.Fatal(err)
	}
	if l.Title() != "default" || l.Modified() || !l.On(ChipCapa) || l.On(ChipRare) {
		t.Errorf("title %s", l.Title())
	}
	v0 := l.Ver()
	l.Toggle(ChipZeroGood)
	if g := shown(); g != "vm,7d1c,Qak,Draft | hhh" || l.Title() != "default*" || l.Ver() == v0 {
		t.Errorf("0 good: %s %s", g, l.Title())
	}
	l.Toggle(ChipZeroGood)
	l.Toggle(ChipCapa)
	l.Toggle(ChipFeatures)
	if g := shown(); g != "Qak,Draft,Api,abc,abcdefgh | hh" {
		t.Errorf("capa, features off: %s", g)
	}
	l.Toggle(ChipCapa)
	l.Toggle(ChipFeatures)
	l.Toggle(ChipRare) // good% < 0.1 and mal% <= 0.5: 5/1000 = 0.5% is rare, 2/1000 too
	if g := shown(); g != "vm,7d1c,Qak,Draft | hhh" {
		t.Errorf("rare: %s", g)
	}
	l.Toggle(ChipRare)
	l.Toggle(ChipCarted)
	if g := shown(); g != "7d1c | hhhhhh" {
		t.Errorf("carted: %s", g)
	}
	snap, err := l.Snapshot("my-view")
	if err != nil || snap.Filter != "carted" || snap.ID != "my-view" || snap.Builtin || !snap.Capa {
		t.Errorf("snapshot %+v %v", snap, err)
	}
	l.Toggle(ChipCarted)
	if err := l.SetFilter("good =="); err == nil {
		t.Error("bad :filter accepted")
	}
	if err := l.SetFilter("kind == string"); err != nil || shown() != "abc,abcdefgh | hhhhh" || l.Title() != "default*" {
		t.Errorf(":filter: %s %v", shown(), err)
	}
	if err := l.Hide(s1.Key); err != nil || shown() != "abcdefgh | hhhhhh" {
		t.Errorf("hide: %s %v", shown(), err)
	}
	if err := l.SetFilter(""); err != nil || l.Modified() {
		t.Errorf("clear: %v", err)
	}
	rm, _ := set.Get("rare-mal")
	if err := l.Use(rm); err != nil {
		t.Fatal(err)
	}
	// rare-mal: strings of 6+ characters only, both rule sets.
	if g := shown(); g != "vm,7d1c,Qak,Draft | hhh" {
		t.Errorf("rare-mal: %s", g)
	}
	// A view sort wins over every profile's.
	vl, err := NewLens(def, []string{"name desc"})
	if err != nil || vl.Sort()[0] != (SortKey{"name", true}) {
		t.Fatal(err)
	}
	if err := vl.Use(rm); err != nil || vl.Sort()[0] != (SortKey{"name", true}) {
		t.Error("view sort lost on Use")
	}
	if _, err := NewLens(def, []string{"nope"}); err == nil {
		t.Error("bad view sort accepted")
	}
	if _, err := l.Snapshot("bad name"); err == nil {
		t.Error("bad snapshot name accepted")
	}
}

func TestThresholds(t *testing.T) {
	th := DefaultThresholds
	if !th.Rare(prevalence(5, 0)) || th.Rare(prevalence(6, 0)) || th.Rare(prevalence(1, 2)) || !th.RareGood(prevalence(900, 1)) {
		t.Error("rare")
	}
	if Pct(0, 0) != 0 || Pct(1, 0) != 100 || Pct(1, 4) != 25 {
		t.Error("pct")
	}
	if c, ok := ChipByID("features"); !ok || c != ChipFeatures || c.Info().Short != "feat" {
		t.Error("chip by id")
	}
}

// SetChip sets a chip whatever it was, and moves the version only when
// it changes something.
func TestLensSetChip(t *testing.T) {
	l, err := NewLens(Builtins()[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	v0 := l.Ver()
	l.SetChip(ChipZeroGood, false)
	if l.Ver() != v0 || l.Modified() {
		t.Error("setting a chip to what it is changed the lens")
	}
	l.SetChip(ChipZeroGood, true)
	l.SetChip(ChipZeroGood, true)
	if !l.On(ChipZeroGood) || l.Ver() != v0+1 || l.Title() != "default*" {
		t.Errorf("on %v ver %d→%d title %s", l.On(ChipZeroGood), v0, l.Ver(), l.Title())
	}
	l.SetChip(NumChips, true) // out of range: nothing
}

// A profile is for a kind when its filter does not rule the kind out:
// the built-ins are for every kind (but "in cart" on YARA-X: the cart
// takes no rule's match), a strings-only filter for strings alone.
func TestProfileFor(t *testing.T) {
	kinds := []evidence.Kind{evidence.KindYaraRule, evidence.KindCapaRule, evidence.KindFeature, evidence.KindString}
	for _, p := range Builtins() {
		for _, k := range kinds {
			if want := p.ID != "carted" || k != evidence.KindYaraRule; p.For(k) != want {
				t.Errorf("%s for %s: %v, want %v", p.ID, k, p.For(k), want)
			}
		}
	}
	for src, want := range map[string][4]bool{
		"":                                {true, true, true, true},
		"good == 0":                       {true, true, true, true},
		"kind != string":                  {true, true, true, false},
		"kind in [yara_rule, capa_rule]":  {true, true, false, false},
		"not kind == feature and mal > 3": {true, true, false, true},
		"kind == string or good == 0":     {true, true, true, true},
		"kind == feature and (kind == string or carted)": {false, false, true, false},
		`kind != yara_rule or ruleset == "prod"`:         {true, true, true, true},
	} {
		f, err := Compile(src)
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		for i, k := range kinds {
			if f.Keeps(k) != want[i] {
				t.Errorf("%q keeps %s: %v, want %v", src, k, f.Keeps(k), want[i])
			}
		}
	}
	noCapa := *Builtins()[0]
	noCapa.Capa = false
	if noCapa.For(evidence.KindCapaRule) || !noCapa.For(evidence.KindFeature) {
		t.Error("a profile with capa off is for CAPA, or not for FEATURES")
	}
}
