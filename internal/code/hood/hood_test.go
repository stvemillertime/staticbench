package hood

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"staticbench/internal/cart"
	"staticbench/internal/code"
	"staticbench/internal/code/funcmap"
	"staticbench/internal/code/xref"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/testdata/gen"
)

func built(t testing.TB, data []byte) (*obj.File, *code.Model, *xref.Index, *Set) {
	t.Helper()
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	x, err := xref.Scan(data, f, m)
	if err != nil {
		t.Fatal(err)
	}
	return f, m, x, Build(data, f, m, x)
}

func members(s *Set, h *Hood) map[string]Use {
	out := map[string]Use{}
	for _, u := range h.Members {
		o := s.Objs[u.Obj]
		name := o.Raw
		switch o.Kind {
		case KImport:
			name = o.Name
		case KTable, KCode, KData:
			name = o.Text
		}
		out[o.Kind.String()+":"+name] = u
	}
	return out
}

func TestBuildHoodPE(t *testing.T) {
	data, in := gen.HoodPE()
	_, _, x, s := built(t, data)
	if s == nil || s.Len() != 4 {
		t.Fatalf("set %v", s.Summary())
	}
	for name, va := range in.Slots {
		if o, ok := x.ObjAt(va); !ok || o.Kind != xref.TSlot || !strings.HasSuffix(o.Text, name) {
			t.Fatalf("slot %s at %#x: %+v (fixture layout moved)", name, va, o)
		}
	}
	ld, ok := s.At(in.Loader)
	if !ok {
		t.Fatal("no Loader hood")
	}
	got := members(s, ld)
	for _, want := range []string{"str:http://gate.example/x.php", "str:Mozilla/4.0 (sbgen)", "import:InternetOpenA",
		"import:VirtualAllocEx", "table:strings[3]", "str:cfg_alpha_1", "str:cfg_beta_22", "str:cfg_gamma_333"} {
		if _, ok := got[want]; !ok {
			t.Errorf("Loader lacks %s; has %v", want, got)
		}
	}
	if u := got["str:cfg_alpha_1"]; !u.Via || u.Refs != 0 {
		t.Errorf("table string use %+v, want Via", u)
	}
	if u := got["import:InternetOpenA"]; !u.Call || u.Refs != 1 {
		t.Errorf("import use %+v", u)
	}
	if ld.Strings != 5 || ld.Imports != 2 || ld.Tables != 1 {
		t.Errorf("counts str %d imp %d tab %d", ld.Strings, ld.Imports, ld.Tables)
	}
	// The cfg string Cfg references directly is one object with Loader's.
	cf, _ := s.At(in.Cfg)
	if u := members(s, cf)["str:cfg_gamma_333"]; u.Via || u.Refs != 1 {
		t.Errorf("Cfg's direct use %+v", u)
	}
	th, _ := s.At(in.Thunk)
	if !th.Thunk {
		t.Error("the thunk is not a thunk")
	}
	// Keys: the strings engine's, the import feature, the table region.
	for _, o := range s.Objs {
		switch {
		case o.Kind == KString && o.Raw == "Mozilla/4.0 (sbgen)":
			if o.Key != evidence.StringValueKey(evidence.EncASCII, o.Raw).String() || o.Len != uint64(len(o.Raw)) {
				t.Errorf("string obj %+v", o)
			}
		case o.Kind == KImport && o.Name == "VirtualAllocEx":
			if o.Key != "feature:pe.imports=kernel32.dll!VirtualAllocEx" {
				t.Errorf("import key %q", o.Key)
			}
		case o.Kind == KTable:
			sum := sha256.Sum256(data[o.Off : o.Off+24])
			if o.Key != fmt.Sprintf("region:table:%x", sum) {
				t.Errorf("table key %q", o.Key)
			}
		}
	}
	ev := s.TableEvidence(evidence.BufferID{1}, x)
	if len(ev) != 1 || ev[0].Kind != evidence.KindRegion || ev[0].Meta["functions"] != "1" || ev[0].Meta["table"] != "strings" ||
		len(ev[0].Spans) != 1 || ev[0].Spans[0].Length != 24 {
		t.Fatalf("table evidence %+v", ev)
	}
	if _, err := evidence.ParseKey(ev[0].Key); err != nil {
		t.Error(err)
	}
}

func TestRank(t *testing.T) {
	data, in := gen.HoodPE()
	_, _, _, s := built(t, data)
	verdict := func(o *Obj) Verdict {
		if o.Raw == "kernel32.dll" {
			return Chaff
		}
		return Unseen
	}
	r := s.Rank(Inputs{Verdict: verdict})
	if len(r) != 3 {
		t.Fatalf("%d ranked, want Loader, Cfg, Dull (no thunk): %+v", len(r), r)
	}
	if h := s.Hoods[r[0].Hood]; h.Func.Start != in.Loader {
		t.Fatalf("first is %s", h.Label())
	}
	top := r[0]
	if top.Unseen != 5 || len(top.APIs) != 2 || top.Score != 5*WUnseen+2*WAPI+WTable {
		t.Errorf("Loader score %+v", top)
	}
	if !strings.Contains(top.Why(), "5 rare str") || !strings.Contains(top.Why(), "VirtualAllocEx") {
		t.Errorf("why %q", top.Why())
	}
	last := r[2]
	if s.Hoods[last.Hood].Func.Start != in.Dull || last.Chaff != 1 || last.Score != WImport {
		t.Errorf("Dull %+v", last)
	}
	// Hits: capa in Cfg's code, YARA-X on the agent string (Loader's).
	r = s.Rank(Inputs{Verdict: verdict, Hits: []Hit{
		{Key: "capa:x", Name: "x", Capa: true, VA: in.Cfg + 2},
		{Key: "yara:prod/y", Name: "y", VA: in.Agent + 3},
	}})
	byStart := map[uint64]Score{}
	for _, sc := range r {
		byStart[s.Hoods[sc.Hood].Func.Start] = sc
	}
	if c := byStart[in.Cfg]; len(c.Capa) != 1 || len(c.Yara) != 0 {
		t.Errorf("Cfg hits %+v", c)
	}
	if l := byStart[in.Loader]; len(l.Yara) != 1 || len(l.Capa) != 0 {
		t.Errorf("Loader hits %+v", l)
	}
	// No verdicts: strings weigh WUnscored.
	r = s.Rank(Inputs{})
	if r[0].Unscored != 5 || r[0].Score != 5*WUnscored+2*WAPI+WTable {
		t.Errorf("unscored %+v", r[0])
	}
	var nilSet *Set
	if nilSet.Rank(Inputs{}) != nil || nilSet.Len() != 0 {
		t.Error("nil set")
	}
}

func TestInteresting(t *testing.T) {
	for name, want := range map[string]string{"VirtualAllocEx": "inject", "InternetOpenA": "net", "CreateProcessW": "exec",
		"GetProcAddress": "resolve", "DnsQuery_A": "net", "connect": "net"} {
		if c, ok := Interesting(name); !ok || c != want {
			t.Errorf("%s: %q %v", name, c, ok)
		}
	}
	for _, name := range []string{"GetModuleHandleA", "ExitProcess", "A", ""} {
		if _, ok := Interesting(name); ok {
			t.Errorf("%s is interesting", name)
		}
	}
}

func TestCohesion(t *testing.T) {
	data, in := gen.HoodPE()
	_, _, _, s := built(t, data)
	key := func(text string) string { return evidence.StringValueKey(evidence.EncASCII, text).String() }
	c := s.Cohesion([]Loc{{Key: key("http://gate.example/x.php")}, {Key: key("Mozilla/4.0 (sbgen)")},
		{Key: "feature:pe.imports=kernel32.dll!VirtualAllocEx"}, {VA: in.Const + 1, HasVA: true}})
	if !c.One() || c.Weak() || s.Hoods[c.Funcs[0]].Func.Start != in.Loader || c.Unplaced != 0 {
		t.Errorf("one function: %+v", c)
	}
	if txt := c.Text(s); !strings.Contains(txt, "one function") || !strings.Contains(txt, "4 items") {
		t.Errorf("text %q", txt)
	}
	// cfg_gamma_333 is in Loader's table and Cfg's code: still one function.
	c = s.Cohesion([]Loc{{Key: key("cfg_gamma_333")}, {Key: key("Mozilla/4.0 (sbgen)")}})
	if !c.One() {
		t.Errorf("table string: %+v", c)
	}
	c = s.Cohesion([]Loc{{Key: key("kernel32.dll")}, {Key: key("Mozilla/4.0 (sbgen)")}, {Key: key("nowhere")}})
	if c.One() || !c.Weak() || c.Groups != 2 || c.Unplaced != 1 {
		t.Errorf("scattered: %+v", c)
	}
	if txt := c.Text(s); !strings.Contains(txt, "scattered") || !strings.Contains(txt, "weaker") || !strings.Contains(txt, "1 not referenced") {
		t.Errorf("text %q", txt)
	}
	if txt := s.Cohesion([]Loc{{Key: key("kernel32.dll")}}).Text(s); txt != "" {
		t.Errorf("one item says %q", txt)
	}
}

func TestConstants(t *testing.T) {
	data, in := gen.HoodPE()
	f, _, _, s := built(t, data)
	dec, ok := disasm.For("x86_64")
	if !ok {
		t.Fatal("no decoder")
	}
	ld, _ := s.At(in.Loader)
	off := ld.Func.Offset
	cs := Constants(dec, data[off:off+int64(ld.Func.End-ld.Func.Start)], ld.Func.Start, func(v uint64) bool {
		_, ok := f.Space().VAToOffset(v)
		return ok
	})
	if len(cs) != 1 || cs[0].Value != uint64(in.ConstValue) || cs[0].Size != 4 || ld.Func.Start+uint64(cs[0].Off) != in.Const+1 {
		t.Fatalf("constants %+v", cs)
	}
	// Small values, masks, powers of two and stack frames are left out.
	for _, b := range [][]byte{
		{0xb8, 0x10, 0, 0, 0},             // mov eax, 0x10
		{0xb8, 0xff, 0xff, 0xff, 0xff},    // mov eax, -1
		{0xb8, 0, 0, 0, 0x80},             // mov eax, 0x80000000
		{0xb8, 0xf0, 0xff, 0xff, 0xff},    // mov eax, 0xfffffff0
		{0x48, 0x81, 0xec, 0, 0x10, 0, 0}, // sub rsp, 0x1000
		{0x25, 0xa5, 0x19, 0x3c, 0x7b},    // and eax, ...
	} {
		if cs := Constants(dec, b, 0x1000, nil); len(cs) != 0 {
			t.Errorf("% x: %+v", b, cs)
		}
	}
	cs = Constants(dec, []byte{0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11}, 0x1000, nil) // movabs
	if len(cs) != 1 || cs[0].Size != 8 || cs[0].Value != 0x1122334455667788 {
		t.Errorf("movabs %+v", cs)
	}
	if arm, ok := disasm.For("arm64"); ok && Constants(arm, make([]byte, 16), 0, nil) != nil {
		t.Error("arm64 constants")
	}
}

// TestWellformed builds every well-formed fixture's neighborhoods and
// checks the set's invariants.
func TestWellformed(t *testing.T) {
	for _, v := range gen.Wellformed() {
		f, err := parsers.Parse(v.Data)
		if err != nil || f.Slices != nil {
			continue
		}
		m, _ := funcmap.Build(context.Background(), v.Data, f)
		x, err := xref.Scan(v.Data, f, m)
		if err != nil {
			continue
		}
		checkSet(t, v.Name, Build(v.Data, f, m, x))
	}
}

func checkSet(t *testing.T, name string, s *Set) {
	t.Helper()
	if s == nil {
		return
	}
	for i := 1; i < len(s.Objs); i++ {
		if s.Objs[i-1].VA >= s.Objs[i].VA {
			t.Fatalf("%s: objects out of order at %d", name, i)
		}
	}
	for i := range s.Hoods {
		h := &s.Hoods[i]
		if h.Func.End <= h.Func.Start {
			t.Fatalf("%s: hood %d empty range", name, i)
		}
		if i > 0 && s.Hoods[i-1].Func.Start >= h.Func.Start {
			t.Fatalf("%s: hoods out of order", name)
		}
		for _, u := range h.Members {
			if u.Obj < 0 || int(u.Obj) >= len(s.Objs) {
				t.Fatalf("%s: member out of range", name)
			}
		}
	}
	_ = s.Rank(Inputs{Verdict: func(*Obj) Verdict { return Unseen }})
	_ = s.Summary()
}

// An import's key becomes a module condition in the cart, for PE, ELF
// and Mach-O (checked against the vendored YARA-X module schema).
func TestImportKeyCondition(t *testing.T) {
	for _, c := range []struct{ format, lib, name, want string }{
		{"pe", "KERNEL32.dll", "VirtualAllocEx", `pe.imports("kernel32.dll", "VirtualAllocEx")`},
		{"elf", "", "connect", "connect"},
		{"macho", "/usr/lib/libSystem.B.dylib", "_dlsym", `in macho.imports : (imports_i == "_dlsym")`},
	} {
		k := importKey(c.format, c.lib, c.name)
		key, err := evidence.ParseKey(k)
		if err != nil {
			t.Fatalf("%s: key %q: %v", c.format, k, err)
		}
		cond, _, problem := cart.FeatureCondition(key.Path, key.Value)
		if problem != "" || !strings.Contains(cond, c.want) {
			t.Errorf("%s: %q → %q (%s)", c.format, k, cond, problem)
		}
	}
	if importKey("dex", "", "x") != "" || importKey("pe", "", "x") != "" {
		t.Error("a format with no module field got a key")
	}
}

// TestBuildHoodARM64: on both ARM64 formats, F0's neighborhood holds the
// strings its ADRP pairs and ADR reach and the imports it calls through
// a stub and loads through a slot, keyed for the cart; the stubs are
// thunks.
func TestBuildHoodARM64(t *testing.T) {
	for _, tc := range []struct {
		name          string
		build         func(...gen.Option) []byte
		dlsym, printf string
		key           string
	}{
		{"ELF", gen.ELF, "dlsym", "printf", "feature:elf.dynsym.name=dlsym"},
		{"MachO", gen.MachO, "_dlsym", "_printf", "feature:macho.imports=_dlsym"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, in := gen.XrefARM64(tc.build)
			_, m, _, s := built(t, data)
			if s == nil {
				t.Fatal("no set")
			}
			h, ok := s.At(in.F0)
			if !ok {
				t.Fatalf("no hood at F0 %#x; model %s", in.F0, m.Summary())
			}
			got := members(s, h)
			for _, want := range []string{"str:krnl32.dll", "str:second.str", "str:cfgdata", "import:" + tc.dlsym, "import:" + tc.printf} {
				if _, ok := got[want]; !ok {
					t.Errorf("F0 lacks %s; has %v", want, got)
				}
			}
			if u := got["import:"+tc.dlsym]; !u.Call {
				t.Errorf("dlsym use %+v, want a call", u)
			}
			var keyed bool
			for _, o := range s.Objs {
				if o.Kind == KImport && o.Name == tc.dlsym && o.Key == tc.key {
					keyed = true
				}
			}
			if !keyed {
				t.Errorf("no import keyed %s", tc.key)
			}
			if st, ok := s.At(in.Stub); ok && !st.Thunk {
				t.Errorf("stub hood %+v is not a thunk", st)
			}
		})
	}
}
