package wizard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
)

var sha = func() evidence.BufferID {
	var b evidence.BufferID
	for i := range b {
		b[i] = byte(i + 0x10)
	}
	return b
}()

func items() []cart.Item {
	return []cart.Item{
		{ID: 1, Kind: cart.KindString, Var: "$s1", Body: `"krnl32.dll"`, Mods: []string{"ascii"}, Snippet: `$s1 = "krnl32.dll" ascii`},
		{ID: 2, Kind: cart.KindString, Var: "$s2", Body: `"/gate.php?id=%s"`, Mods: []string{"wide"}, Snippet: `$s2 = "/gate.php?id=%s" wide`},
		{ID: 3, Kind: cart.KindHex, Var: "$h1", Body: "{ 8A 0C 08 80 F1 5A 88 0C }", Snippet: "$h1 = { 8A 0C 08 80 F1 5A 88 0C }"},
		{ID: 4, Kind: cart.KindFeature, Snippet: `pe.imphash() == "f34d5f2d4577ed6d9ceec516c1f5a744"`},
		{ID: 5, Kind: cart.KindBlob, Snippet: `hash.sha256(0x400, 1024) == "` + strings.Repeat("ab", 32) + `"`},
		{ID: 6, Kind: cart.KindRule, Snippet: "// copy\nrule X { condition: true }"},
		{ID: 7, Kind: cart.KindString, Var: "$s3", Body: `"stage2"`, Mods: []string{"ascii"}, FLOSS: "decoded", Snippet: `$s3 = "stage2" ascii`},
		{ID: 8, Kind: cart.KindBlob, Pending: "hashing…"},
	}
}

func draft(t *testing.T) *Draft {
	t.Helper()
	return New(items(), Sample{SHA256: sha, Size: 300 << 10, Format: "pe"}, DefaultSetup("sm"), "2026-11-13")
}

// Every template renders a rule YARA-X compiles against the default
// prelude, with every item it can take.
func TestTemplatesCompile(t *testing.T) {
	for _, tpl := range append(slices.Clone(Templates), FinderCluster) {
		for _, guard := range Guards {
			d := draft(t)
			d.Template = tpl
			if tpl == FinderCluster {
				// Every row from the finder, one pinned member with them all.
				d.Finder = &Finder{Rows: map[evidence.CartID]FinderRow{}, Members: []Member{member(1, "pe", 1<<20, 1, 2, 3, 4, 5, 7)}}
				for _, it := range d.Items {
					d.Finder.Rows[it.ID] = FinderRow{Of: 2, Cover: 2}
				}
			}
			d.Guard, d.GuardSet = guard, true
			d.Meta.Set("description", "a test rule for the wizard")
			r := d.Sync()
			chk, err := rulesets.CheckRule(rulesets.DefaultPrelude, r.Text)
			if err != nil || !chk.OK() {
				t.Fatalf("%s/%q: %v %v\n%s", tpl, guard, err, chk.Errors, r.Text)
			}
		}
	}
}

func TestSuggest(t *testing.T) {
	its := items()
	for _, c := range []struct {
		pick []int
		want Template
	}{
		{[]int{0, 1}, StringsNofM},
		{[]int{0, 3}, FeatureAnchor},
		{[]int{3}, FeatureAnchor},
		{[]int{2}, CodePattern},
		{[]int{4}, ConfigBlob},
		{[]int{0, 2}, CodePattern},
		{[]int{0, 1, 2}, StringsNofM},
		{nil, StringsNofM},
	} {
		var in []cart.Item
		for _, i := range c.pick {
			in = append(in, its[i])
		}
		if got := Suggest(in); got != c.want {
			t.Errorf("%v: %s, want %s", c.pick, got, c.want)
		}
	}
}

func TestRenderMapping(t *testing.T) {
	d := draft(t)
	if d.Template != FeatureAnchor {
		t.Fatalf("suggested %s", d.Template)
	}
	r := d.Sync()
	slots := map[evidence.CartID]Slot{}
	for _, e := range r.Entries {
		slots[e.Item.ID] = e.Slot
	}
	want := map[evidence.CartID]Slot{1: SlotCounted, 2: SlotCounted, 3: SlotOff, 4: SlotCondition, 5: SlotOff, 6: SlotOff, 7: SlotOff, 8: SlotOff}
	for f, s := range want {
		if slots[f] != s {
			t.Errorf("feature-anchor: F%d slot %s, want %s", f, slots[f], s)
		}
	}
	if !strings.Contains(r.Text, "is_pe\n        and filesize < 2MB\n        and pe.imphash() == \"f34d") || !strings.Contains(r.Text, "and any of ($s1, $s2)") {
		t.Errorf("condition:\n%s", r.Text)
	}
	if d.Meta.Get("cart_flags") != "F-0001,F-0002,F-0004" {
		t.Errorf("cart_flags %q", d.Meta.Get("cart_flags"))
	}
	if r.Name != "MAL_Win_10111213" {
		t.Errorf("name %s", r.Name)
	}

	d.Template = StringsNofM
	r = d.Render()
	if !strings.Contains(r.Text, "2 of ($s1, $s2, $h1, $s3)") || !strings.Contains(r.Text, `$s3 = "stage2" ascii wide xor`) {
		t.Errorf("strings-n-of-m:\n%s", r.Text)
	}
	// Required, off, N.
	if s, err := d.CycleSlot(1, 1); err != nil || s != SlotRequired {
		t.Fatalf("cycle: %v %v", s, err)
	}
	if _, err := d.CycleSlot(6, 1); err == nil {
		t.Error("a rule copy took a slot")
	}
	if n, m := d.StepN(5); n != 3 || m != 3 {
		t.Errorf("StepN %d of %d", n, m)
	}
	r = d.Render()
	if !strings.Contains(r.Text, "all of ($s2, $h1, $s3)\n        and $s1") {
		t.Errorf("required:\n%s", r.Text)
	}
	d.CycleTemplate(1)
	if d.Template != FeatureAnchor || d.N != 0 || d.Tunes[1].Slot != SlotAuto {
		t.Errorf("template cycle kept tuning: %+v", d)
	}
}

func TestCodePatternInCode(t *testing.T) {
	d := draft(t)
	d.Template = CodePattern
	r := d.Render()
	if !strings.Contains(r.Text, "for any section in pe.sections") || !strings.Contains(r.Text, "any of ($h1) in (section.raw_data_offset") {
		t.Errorf("in code:\n%s", r.Text)
	}
	d.Guard, d.GuardSet = "is_elf", true
	if r = d.Render(); strings.Contains(r.Text, "pe.sections") {
		t.Errorf("in code without a PE guard:\n%s", r.Text)
	}
}

func TestToggle(t *testing.T) {
	d := draft(t)
	if _, err := d.Toggle(3, ModNocase); err == nil {
		t.Error("hex took a modifier")
	}
	got, err := d.Toggle(1, ModXor)
	if err != nil || got != "ascii xor" {
		t.Errorf("xor: %q %v", got, err)
	}
	got, _ = d.Toggle(1, ModNocase)
	if !strings.HasPrefix(got, "ascii nocase (xor and base64 off") {
		t.Errorf("nocase: %q", got)
	}
	got, _ = d.Toggle(1, ModASCIIWide)
	if got != "ascii wide nocase" {
		t.Errorf("wide: %q", got)
	}
	got, _ = d.Toggle(1, ModBase64)
	if !strings.HasPrefix(got, "ascii wide base64 (nocase and xor off") {
		t.Errorf("base64: %q", got)
	}
	d.Items = append(d.Items, cart.Item{ID: 9, Kind: cart.KindString, Var: "$s9", Body: `"ab"`, Mods: []string{"ascii"}, Snippet: `$s9 = "ab" ascii`})
	if _, err := d.Toggle(9, ModBase64); err == nil {
		t.Error("base64 on 2 bytes")
	}
	// A FLOSS string's default tune shows its modifiers; toggling keeps them.
	if tn := d.TuneOf(d.Items[6]); !tn.Xor || !tn.ASCIIWide {
		t.Errorf("FLOSS tune %+v", tn)
	}
	got, _ = d.Toggle(7, ModXor)
	if got != "ascii wide" {
		t.Errorf("FLOSS xor off: %q", got)
	}
	// Every combination the toggles allow compiles.
	d.Template = StringsNofM
	d.Meta.Set("description", "a test rule for the wizard")
	for _, a := range Modifiers {
		for _, b := range Modifiers {
			_, _ = d.Toggle(2, a)
			_, _ = d.Toggle(2, b)
			r := d.Sync()
			if chk, _ := rulesets.CheckRule(rulesets.DefaultPrelude, r.Text); !chk.OK() {
				t.Fatalf("%s+%s: %v\n%s", a, b, chk.Errors, r.Text)
			}
		}
	}
}

func TestGuardSizeCycle(t *testing.T) {
	d := draft(t)
	if d.GuardNow() != "is_pe" || d.SizeNow() != 2<<20 {
		t.Fatalf("auto %s %d", d.GuardNow(), d.SizeNow())
	}
	if g := d.CycleGuard(1); g != "is_pe_dll" {
		t.Errorf("guard %s", g)
	}
	if g := d.CycleGuard(-2); g != "" {
		t.Errorf("guard %q", g)
	}
	if s := d.CycleSize(1); s != 5<<20 {
		t.Errorf("size %d", s)
	}
	d.Size = 0
	if r := d.Render(); strings.Contains(r.Text, "filesize") || strings.Contains(r.Text, "is_pe") {
		t.Errorf("no guard, no size:\n%s", r.Text)
	}
	big := Sample{Size: 200 << 20}
	if big.AutoSize() != 0 {
		t.Error("auto size past 100 MB")
	}
	dll := Sample{Format: "pe", DLL: true}
	if dll.AutoGuard() != "is_pe_dll" {
		t.Error("dll guard")
	}
}

func TestAtoms(t *testing.T) {
	if b := longestFixed("{ 8B 45 ?? 89 45 FC [2-4] 33 }"); len(b) != 3 {
		t.Errorf("longest fixed %x", b)
	}
	if _, q := bestAtom([]byte{0, 0, 0, 0, 0}); q >= commonAtom {
		t.Errorf("zeros quality %d", q)
	}
	if a, q := bestAtom([]byte("krnl32.dll")); q < commonAtom || len(a) != 4 {
		t.Errorf("krnl32 %q %d", a, q)
	}
	for _, s := range []string{`"a\"b\\c\x00\t"`, `"plain"`} {
		if _, ok := Unquote(s); !ok {
			t.Errorf("unquote %s", s)
		}
	}
	for _, s := range []string{`"\x0"`, `"abc`, `"\q"`} {
		if _, ok := Unquote(s); ok {
			t.Errorf("unquote accepted %s", s)
		}
	}
	// cart.Quote round-trips.
	raw := []byte("a\"\\\x00\x7f\xff\t\r\nz")
	if got, ok := Unquote(cart.Quote(raw)); !ok || string(got) != string(raw) {
		t.Errorf("round trip %q", got)
	}
}

func TestSchema(t *testing.T) {
	s, err := ParseSchema([]byte(`
[fields.description]
min = 20
[fields.reviewer]
type = "string"
required = true
[fields.tlp]
type = "enum"
values = ["clear", "green", "amber"]
[fields.date]
required = false
`), "drafts/schema.toml")
	if err != nil {
		t.Fatal(err)
	}
	f, _ := s.Field("description")
	if *f.Min != 20 || *f.Max != 200 || f.Required { // optional by default; a schema may still bound it
		t.Errorf("description %+v", f)
	}
	if f, _ := s.Field("date"); !f.Auto || f.Required {
		t.Errorf("date %+v", f)
	}
	if s.Fields[len(s.Fields)-1].Name != "tlp" || s.Fields[len(s.Fields)-2].Name != "reviewer" {
		t.Errorf("order %+v", s.Fields)
	}
	for _, bad := range []string{`[fields.x]
type = "blob"`, `[fields."bad name"]
type = "string"`, `[other]
x = 1`, `[fields.x]
type = "enum"`, `[fields.x]
min = "a"`, `[fields.x]
color = 1`} {
		if _, err := ParseSchema([]byte(bad), "t"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}

	m := NewMeta(s, "sm", "2026-11-13", Sample{SHA256: sha})
	m.Set("description", "too short")
	m.Set("score", "101")
	m.Set("tlp", "red")
	m.Set("ttp", "T1059,,T1027")
	got := map[string]string{}
	for _, p := range m.Validate() {
		got[p.Field] = p.Text
	}
	for _, want := range []string{"description", "score", "reviewer", "tlp", "ttp", "cart_flags"} {
		if got[want] == "" {
			t.Errorf("no problem for %s: %v", want, got)
		}
	}
	// A schema.toml from when samples had families: its "family" type was
	// free text, and still reads as that.
	old, err := ParseSchema([]byte("[fields.actor]\ntype = \"family\"\n"), "t")
	if f, ok := old.Field("actor"); err != nil || !ok || f.Type != TypeString {
		t.Errorf("an old schema's family type: %+v %v", f, err)
	}
	if _, ok := DefaultSchema().Field("family"); ok {
		t.Error("the default schema has a family field")
	}
}

func TestAutoNameSuffix(t *testing.T) {
	d := draft(t)
	base := d.Sync().Name
	if base != "MAL_Win_10111213" {
		t.Fatalf("automatic name %q", base)
	}
	d.Name, d.NameSet = "Mine", true
	d.SetSuffix(CodeSuffix("sub_4015b2"))
	if n := d.Sync().Name; n != base+"_Code_4015b2" || CheckName(n) != "" {
		t.Errorf("suffix: %q", n)
	}
	d.Name, d.NameSet = "Mine", true
	d.SetSuffix("Code_4015b2") // the same function again keeps a typed name
	if n := d.Sync().Name; n != "Mine" {
		t.Errorf("typed name dropped: %q", n)
	}
	for in, want := range map[string]string{"main.main": "Code_main_main", "?f@@YAXXZ": "Code_f_YAXXZ", "": "Code", "sub_": "Code",
		strings.Repeat("a", 90): "Code_" + strings.Repeat("a", 40)} {
		if got := CodeSuffix(in); got != want {
			t.Errorf("CodeSuffix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBreakLongLines(t *testing.T) {
	short := "$h1 = { 6B 72 6E 6C }"
	if got := breakHex(short, "        "); got != short {
		t.Errorf("short hex changed: %q", got)
	}
	var toks []string
	for i := range 70 {
		toks = append(toks, fmt.Sprintf("%02X", i))
	}
	toks[20], toks[40] = "[4-6]", "??"
	long := "$h1 = { " + strings.Join(toks, " ") + " }"
	got := breakHex(long, "        ")
	lines := strings.Split(got, "\n")
	if len(lines) < 5 || lines[0] != "$h1 = {" || lines[len(lines)-1] != "        }" {
		t.Fatalf("broken hex:\n%s", got)
	}
	for _, l := range lines[1 : len(lines)-1] {
		if !strings.HasPrefix(l, "            ") || len(l) > RuleWidth || len(strings.Fields(l)) > 16 {
			t.Errorf("hex row %q", l)
		}
	}
	if strings.Join(strings.Fields(got), " ") != long {
		t.Errorf("the tokens changed:\n%s", got)
	}
	if got := breakSet([]string{"$s1", "$s2"}, false); got != "($s1, $s2)" {
		t.Errorf("short set: %q", got)
	}
	var names []string
	for i := range 40 {
		names = append(names, fmt.Sprintf("$s%d", i+1))
	}
	set := breakSet(names, false)
	sl := strings.Split(set, "\n")
	if sl[0] != "(" || sl[len(sl)-1] != "        )" || len(sl) < 4 {
		t.Fatalf("broken set:\n%s", set)
	}
	for _, l := range sl {
		if len(l) > RuleWidth {
			t.Errorf("set row %q is %d wide", l, len(l))
		}
	}
	if strings.Join(strings.Fields(set), " ") != "( "+strings.Join(names, ", ")+" )" {
		t.Errorf("the names changed:\n%s", set)
	}
}
