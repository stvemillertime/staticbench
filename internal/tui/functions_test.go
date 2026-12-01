package tui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views/dis"
	"staticbench/testdata/gen"
)

// fnText is hand-assembled, inert x86-64 for a PE32+ .text with .pdata
// ranges (only decoded, never run):
//
//	A [0x00,0x20)  push rbp … je 0x0f; call B; jmp 0x14; mov eax, 1 (the hit); pop rbp; ret
//	               then data that would decode as a mov crossing A's end
//	B [0x40,0x50)  xor eax, eax; ret
func fnText() []byte {
	t := make([]byte, 0x60)
	for i := range t {
		t[i] = 0xcc
	}
	copy(t, []byte{
		0x55, 0x48, 0x89, 0xe5, // push rbp; mov rbp, rsp
		0x85, 0xc0, // test eax, eax
		0x74, 0x07, // je 0x0f
		0xe8, 0x33, 0x00, 0x00, 0x00, // call 0x40
		0xeb, 0x05, // jmp 0x14
		0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1  <- SB_Code $c
		0x5d, 0xc3, // pop rbp; ret
	})
	copy(t[0x18:], []byte{0x48, 0xb8, 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A'})
	copy(t[0x40:], []byte{0x31, 0xc0, 0xc3})
	return t
}

const fnHit = 0x0f // .text offset of SB_Code's $c

func fnFixture() []byte {
	return gen.PE(gen.PE64, gen.Section(".text", fnText()),
		gen.Functions(gen.Func{Off: 0, Size: 0x20}, gen.Func{Off: 0x40, Size: 0x10}))
}

// newFnApp opens data with a YARA-X rule, SB_Code, whose $c matches the
// bytes at .text+hit.
func newFnApp(t *testing.T, data []byte, hit int64) (*App, obj.Section, string) {
	t.Helper()
	a := newSampleApp(t, data, 160, 48, nil)
	s := textSection(t, a.file)
	k, _ := evidence.YaraKey("prod", "SB_Code")
	rule := evidence.New(k, "prod", "SB_Code")
	rule.Children = []evidence.Evidence{{Kind: evidence.KindYaraRule, Value: "$c",
		Spans: []evidence.Span{{BufferID: a.buf.ID, Offset: s.Offset + hit, Length: 5, Label: "$c"}}}}
	a.Update(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: adapters.SlotYara, Impl: "yara-x", Version: "test", Evidence: []evidence.Evidence{rule}})
	a.Update(bus.EvidenceBatch{Buffer: a.buf.ID, Engine: adapters.SlotYara, Seq: 1, Done: true})
	a.Render()
	return a, s, k.String()
}

// checkFunction is the done-when: the center view is the function view of
// the function [start, end), the cursor on the hit's instruction, the hit
// in role, and no instruction outside the function.
func checkFunction(t *testing.T, a *App, start, end, hitVA uint64, role theme.Role) *dis.View {
	t.Helper()
	v := disView(t, a)
	g := v.Function()
	if g == nil {
		t.Fatalf("no function view: %q (status %q)", v.Message(), a.Status())
	}
	if g.Func.Start != start || g.Func.End != end {
		t.Fatalf("function [%#x,%#x), want [%#x,%#x)", g.Func.Start, g.Func.End, start, end)
	}
	if ln, _ := v.Cursor(); ln.Addr != hitVA {
		t.Errorf("cursor on %#x %q, want the hit %#x", ln.Addr, ln.Text(), hitVA)
	}
	if h := v.HitSpan(); role >= 0 && (h.Role != role || h.Len == 0) {
		t.Errorf("hit %+v, want role %v", h, role)
	}
	for _, ln := range v.Listing().Lines {
		if ln.Addr < start || ln.Addr+uint64(ln.Len) > end {
			t.Errorf("%#x %q is outside the function", ln.Addr, ln.Text())
		}
	}
	return v
}

// Selecting a YARA-X hit and pressing g F
// lands on its function's listing with the hit highlighted, and nothing
// past the function's end is decoded.
func TestFunctionFromYaraHit(t *testing.T) {
	a, s, key := newFnApp(t, fnFixture(), fnHit)
	a.selectEvidence(key)
	a.focus = PanelEvidence
	pressDrain(a, "g", "F")
	v := checkFunction(t, a, s.Addr, s.Addr+0x20, s.Addr+fnHit, theme.Yara)
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"fn entry · .pdata · " + fmtHex(s.Addr) + "–" + fmtHex(s.Addr+0x20), "4 blocks · 9 insts", "── block " + fmtHex(s.Addr+0x0f), "mov    eax, 0x1", "hit yara:prod/SB_Code $c"} {
		if !strings.Contains(frame, want) {
			t.Errorf("frame lacks %q:\n%s", want, frame)
		}
	}
	if !strings.Contains(a.Status(), "fn entry (.pdata): 4 blocks, 9 instructions") {
		t.Errorf("status %q", a.Status())
	}
	// The graph went into the code model.
	if g, ok := a.CodeModel().Graphs.Get(s.Addr); !ok || g != v.Function() {
		t.Error("the graph is not in the code model")
	}
}

func fmtHex(v uint64) string {
	const d = "0123456789abcdef"
	if v == 0 {
		return "0x0"
	}
	var b []byte
	for ; v > 0; v >>= 4 {
		b = append([]byte{d[v&15]}, b...)
	}
	return "0x" + string(b)
}

// The same from the Inspector's match row, from the evidence row's
// context menu (mouse), and from the palette: one command, three ways.
func TestFunctionParity(t *testing.T) {
	t.Run("inspector", func(t *testing.T) {
		a, s, key := newFnApp(t, fnFixture(), fnHit)
		a.selectEvidence(key)
		a.focus = PanelInspector
		pressDrain(a, "g", "F")
		checkFunction(t, a, s.Addr, s.Addr+0x20, s.Addr+fnHit, theme.Yara)
	})
	t.Run("menu", func(t *testing.T) {
		a, s, _ := newFnApp(t, fnFixture(), fnHit)
		er, _ := a.Layout().Rect(PanelEvidence)
		y := lineWith(a, "SB_Code")
		if y < 0 {
			t.Fatal("no SB_Code row")
		}
		a.Update(tea.MouseClickMsg{X: er.X + 4, Y: y, Button: tea.MouseRight})
		a.Render()
		open, items := a.MenuOpen()
		i := slices.Index(items, "Disassemble function")
		if !open || i < 0 {
			t.Fatalf("evidence menu: %v", items)
		}
		it := a.MenuItems()[i]
		clickDrain(a, it.X, it.Y, tea.MouseLeft)
		checkFunction(t, a, s.Addr, s.Addr+0x20, s.Addr+fnHit, theme.Yara)
	})
	t.Run("palette", func(t *testing.T) {
		a, s, key := newFnApp(t, fnFixture(), fnHit)
		a.selectEvidence(key)
		a.focus = PanelEvidence
		a.Run("palette.open", Args{})
		typeText(a, "disassemble function")
		pressDrain(a, "enter")
		checkFunction(t, a, s.Addr, s.Addr+0x20, s.Addr+fnHit, theme.Yara)
	})
	t.Run("hex bytes", func(t *testing.T) {
		a, s, _ := newFnApp(t, fnFixture(), fnHit)
		a.cmdJump(Args{HasOffset: true, Offset: s.Offset + 0x41, Length: 1})
		a.focus = PanelCenter
		pressDrain(a, "g", "F")
		checkFunction(t, a, s.Addr+0x40, s.Addr+0x50, s.Addr+0x40, theme.Selection)
	})
}

// Following the call is a history entry: g b opens B, Ctrl-O comes back
// to A with the cursor where it was, Ctrl-I goes forward again.
func TestFunctionFollowHistory(t *testing.T) {
	a, s, key := newFnApp(t, fnFixture(), fnHit)
	a.selectEvidence(key)
	a.focus = PanelEvidence
	pressDrain(a, "g", "F")
	v := checkFunction(t, a, s.Addr, s.Addr+0x20, s.Addr+fnHit, theme.Yara)
	// je → its target inside A: the cursor moves, recorded.
	pressDrain(a, "g", "g")
	for range 2 {
		pressDrain(a, "j")
	}
	if ln, _ := v.Cursor(); ln.Text() != "test eax, eax" {
		t.Fatalf("cursor on %q", ln.Text())
	}
	pressDrain(a, "j") // je
	pressDrain(a, "g", "b")
	if ln, _ := v.Cursor(); ln.Addr != s.Addr+0x0f {
		t.Fatalf("je followed to %#x", ln.Addr)
	}
	pressDrain(a, "ctrl+o")
	if ln, _ := v.Cursor(); ln.Mnemonic != "jz" {
		t.Errorf("back left the cursor on %q", ln.Text())
	}
	// call B → B's function view.
	pressDrain(a, "j") // call
	if ln, _ := v.Cursor(); ln.Mnemonic != "call" {
		t.Fatalf("cursor on %q", ln.Text())
	}
	pressDrain(a, "g", "b")
	if g := v.Function(); g == nil || g.Func.Start != s.Addr+0x40 {
		t.Fatalf("call did not open B: %+v (%q)", g, a.Status())
	}
	pressDrain(a, "ctrl+o")
	if g := v.Function(); g == nil || g.Func.Start != s.Addr {
		t.Fatalf("back did not return to A: %q", a.Status())
	}
	if ln, _ := v.Cursor(); ln.Mnemonic != "call" {
		t.Errorf("back to A on %q, want the call", ln.Text())
	}
	pressDrain(a, "alt+right")
	if g := v.Function(); g == nil || g.Func.Start != s.Addr+0x40 {
		t.Errorf("forward did not return to B: %q", a.Status())
	}
}

// fn: lists the map's functions by name and opens one; sub_<va> works for
// an address the map does not know (a heuristic function).
func TestGotoFunc(t *testing.T) {
	a, s, _ := newFnApp(t, fnFixture(), fnHit)
	pressDrain(a, "g", "F") // builds the map (no bus in tests)
	items := a.gotoItems("fn:sub_" + strings.TrimPrefix(fmtHex(s.Addr+0x40), "0x"))
	if len(items) == 0 || !items[0].runnable || !strings.Contains(items[0].Title, ".pdata") {
		t.Fatalf("fn:sub_ items %+v", items)
	}
	cmd := a.Run(items[0].Command, items[0].Args)
	drain(a, cmd)
	checkFunction(t, a, s.Addr+0x40, s.Addr+0x50, s.Addr+0x40, -1) // no hit: opened by name
	if got := a.gotoItems("fn:"); got[0].runnable {
		t.Error("fn: with nothing typed should hint")
	}
	if got := a.gotoItems("fn:no_such_function"); got[0].runnable {
		t.Errorf("unknown name: %+v", got)
	}
	// By name: the entry point's seed.
	if got := a.gotoItems("fn:entry"); !got[0].runnable || !strings.Contains(got[0].Title, "fn entry") {
		t.Errorf("fn:entry: %+v", got)
	}
}

// A 32-bit PE has no function map, so the hit's function starts
// at the prologue the walk-back finds, marked heuristic.
func TestFunctionHeuristic(t *testing.T) {
	text := make([]byte, 0x40)
	for i := range text {
		text[i] = 0xcc
	}
	copy(text, []byte{0x55, 0x8b, 0xec, 0x31, 0xc0, 0x5d, 0xc3})                          // entry: push ebp; mov ebp, esp; xor eax, eax; pop ebp; ret
	copy(text[0x20:], []byte{0x55, 0x8b, 0xec, 0xb8, 0x41, 0x41, 0x41, 0x41, 0x5d, 0xc3}) // sub_: … mov eax, 0x41414141 (the hit)
	a, s, key := newFnApp(t, gen.PE(gen.PE32, gen.X86, gen.Section(".text", text)), 0x23)
	a.selectEvidence(key)
	a.focus = PanelEvidence
	pressDrain(a, "g", "F")
	v := checkFunction(t, a, s.Addr+0x20, s.Addr+0x2a, s.Addr+0x23, theme.Yara)
	if !strings.Contains(strings.Join(plain(a), "\n"), "· heuristic ·") || !strings.Contains(a.Status(), "walked back 0x3 to a prologue") {
		t.Errorf("status %q note %q", a.Status(), v.Note())
	}
}

// A hit in data says so; the Dis view does not pretend.
func TestFunctionDataHit(t *testing.T) {
	data := gen.PE(gen.PE64, gen.Section(".text", fnText()), gen.Section(".rdata", []byte("krnl32.dll\x00")))
	a := newSampleApp(t, data, 160, 48, nil)
	rd, _ := a.file.Section(".rdata")
	a.cmdJump(Args{HasOffset: true, Offset: rd.Offset, Length: 4})
	a.focus = PanelCenter
	pressDrain(a, "g", "F")
	if !strings.Contains(a.Status(), "not in executable code") || !strings.Contains(a.Status(), "xref scan") {
		t.Errorf("status %q", a.Status())
	}
}

// A second hit in a function already shown needs no job: the graph comes
// from the cache.
func TestFunctionCache(t *testing.T) {
	a, s, key := newFnApp(t, fnFixture(), fnHit)
	a.selectEvidence(key)
	a.focus = PanelEvidence
	pressDrain(a, "g", "F")
	checkFunction(t, a, s.Addr, s.Addr+0x20, s.Addr+fnHit, theme.Yara)
	a.cmdJump(Args{HasOffset: true, Offset: s.Offset + 0x04, Length: 2})
	a.focus = PanelCenter
	a.Run("view.select", Args{View: 1})
	if cmd := a.Run("dis.func", Args{}); cmd != nil {
		t.Error("a cached function started a job")
	}
	if ln, _ := disView(t, a).Cursor(); ln.Addr != s.Addr+0x04 {
		t.Errorf("cursor %#x", ln.Addr)
	}
}

func TestGoldenFunction(t *testing.T) {
	for _, sz := range goldenSizes {
		a, _, key := newFnApp(t, fnFixture(), fnHit)
		a.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		a.selectEvidence(key)
		a.focus = PanelEvidence
		pressDrain(a, "g", "F")
		checkGolden(t, "function", sz[0], sz[1], a.Render())
	}
}
