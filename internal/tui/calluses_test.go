package tui

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/parsers"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views/dis"
	"staticbench/testdata/gen"
)

// On a 32-bit PE the functions a function calls are starts (the xref
// scan's call targets), so the uses list of a function holds what its own
// instructions reference: the entry of gen.CallsPE32 uses no string, and
// B's string has the instruction that pushes it. Before, the entry's uses
// were every string of the section, each "(no instruction of this
// function names it)". A use that only the bytes past the listing
// reference says where, and Enter opens the code there.
func TestFuncUsesCallTargets(t *testing.T) {
	data, in := gen.CallsPE32()
	a := newEvidenceApp(t, data, 150, 40, nil)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	fm := funcMapMsg{ID: a.buf.ID, FuncMaps: triage.FuncMaps{Model: m}}
	a.Update(fm)
	a.Update(scanXrefs(context.Background(), fm, data, a.file))
	a.Update(tea.WindowSizeMsg{Width: 150, Height: 40})
	open := func(va uint64) *dis.View {
		t.Helper()
		off, ok := a.file.Space().VAToOffset(va)
		if !ok {
			t.Fatalf("%#x is not in the file", va)
		}
		drain(a, a.openFunction(a.sampleTab, fnRequest{off: off, va: va, start: true, cur: va}))
		v := a.dis.view
		if v == nil || v.Function() == nil || v.Function().Func.Start != va {
			t.Fatalf("the function at %#x is not shown (status %q)", va, a.Status())
		}
		return v
	}
	v := open(in.A)
	for _, u := range v.Uses() {
		if u.Kind == "str" {
			t.Errorf("the entry lists the string %s, which B or C pushes", u.Text)
		}
	}
	v = open(in.B)
	us := v.Uses()
	if len(us) != 1 || us[0].Kind != "str" || !us[0].Has || us[0].VA != in.B || !strings.Contains(us[0].Text, "calls.fixture.b") {
		t.Fatalf("B's uses %+v, want its string at %#x", us, in.B)
	}
	if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, "fn sub_401030 · heuristic") || strings.Contains(frame, "no instruction of this function") {
		t.Errorf("B's function view:\n%s", frame)
	}
	// A use that the listing does not hold: it says where, and Enter goes.
	v = open(in.A)
	v.SetUses([]dis.Use{{Kind: "str", Text: `"calls.fixture.c"`, Past: in.C}})
	press(a, "g", "g")
	if frame := strings.Join(plain(a), "\n"); !strings.Contains(frame, `"calls.fixture.c"  → 401040, after this listing's end (Enter opens it)`) {
		t.Errorf("the use past the listing:\n%s", frame)
	}
	if u, _, ok := v.CursorUse(); !ok || u.Past != in.C {
		t.Fatalf("g g is not on the use: %+v %v", u, ok)
	}
	pressDrain(a, "enter")
	if g := a.dis.view.Function(); g == nil || g.Func.Start != in.C {
		t.Errorf("Enter did not open the function at %#x (status %q)", in.C, a.Status())
	}
	if ln, ok := a.dis.view.Cursor(); !ok || ln.Addr != in.C {
		t.Errorf("the cursor is at %#x, want %#x", ln.Addr, in.C)
	}
}
