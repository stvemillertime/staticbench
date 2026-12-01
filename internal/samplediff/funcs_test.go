package samplediff

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"staticbench/testdata/gen"
)

// TestRebuiltFunctions: the changes of two builds' code are grouped by
// function and read as instructions.
func TestRebuiltFunctions(t *testing.T) {
	c := gen.Rebuilt(7)
	r := diffOf(t, c.A, c.B)
	text := section(t, r, ".text")
	if !text.Insts {
		t.Fatal(".text was not read as instructions")
	}
	changed, onlyA, onlyB := text.FuncMix()
	// The eight with other constants, the one with a larger frame, and
	// the pair that changed places and constants. The dispatcher is the
	// same: a call fewer and a call more, and every target an address.
	if want := len(c.Const) + 1 + 2; changed != want || onlyA != 1 || onlyB != 1 {
		for i := range text.Funcs {
			f := &text.Funcs[i]
			t.Logf("%s %s → %s  A %#x+%d B %#x+%d moved %v, %d hunks", f.Where, f.Name, f.NameB, f.A.Offset, f.A.Length, f.B.Offset, f.B.Length, f.Moved, len(f.Hunks))
		}
		t.Fatalf("functions: %d changed, %d only in A, %d only in B; want %d, 1, 1", changed, onlyA, onlyB, want)
	}
	// Of the pair that only changed places at least one is paired by
	// its instructions and not by where its bytes align.
	if text.FuncsMoved < 1 {
		t.Error("no function is the same and paired by its instructions")
	}
	if got := len(text.Funcs) + text.FuncsSame; got != c.Funcs+1 {
		t.Errorf("%d functions listed or the same, want A's %d and the one only B has", got, c.Funcs)
	}
	moved, frameOnly := 0, 0
	for i := range text.Funcs {
		f := &text.Funcs[i]
		frame, other := f.FrameMix()
		switch {
		case f.Where == OnlyA || f.Where == OnlyB:
			if len(f.Text) == 0 || f.Insts < 14 || f.Text[0] != "push rbp" {
				t.Errorf("%s %s: %d instructions, text %q", f.Where, f.Name, f.Insts, f.Text)
			}
			if f.Where == OnlyB && !slices.ContainsFunc(f.Text, func(s string) bool { return strings.HasPrefix(s, "mov ebx, 0x7") }) {
				t.Errorf("the new function does not read as itself: %q", f.Text)
			}
		case f.Moved:
			moved++
			if len(f.Hunks) != 2 {
				t.Errorf("the function that moved and changed has %d changes, want its two constants", len(f.Hunks))
			}
		case other == 0 && frame > 0:
			frameOnly++
		}
		// A changed constant reads as one.
		if f.Where == Changed && frame == 0 {
			want := [2]string{fmt.Sprintf("mov eax, %#x", c.OldConst), fmt.Sprintf("mov eax, %#x", c.NewConst)}
			for k := range f.Hunks {
				o := &f.Hunks[k]
				if len(o.TextA) != 1 || len(o.TextB) != 1 || o.TextA[0] != want[0] || o.TextB[0] != want[1] {
					t.Errorf("%s: a change reads %q → %q, want %q → %q", f.Name, o.TextA, o.TextB, want[0], want[1])
				}
			}
		}
	}
	if moved < 1 || moved > 2 || frameOnly != 1 {
		t.Errorf("%d functions moved and changed and %d changed only their frame; want 1 or 2 and 1", moved, frameOnly)
	}
	// The summary says it in a line.
	var code string
	for _, f := range r.Summary {
		if f.Label == "code" {
			code = f.Text
		}
	}
	for _, want := range []string{".text: 11 functions changed (1 only in the size of the frame)", "1 only in A", "1 only in B", " the same", "addresses moved"} {
		if !strings.Contains(code, want) {
			t.Errorf("the summary's code line lacks %q: %q", want, code)
		}
	}
}

// TestSummary: what two builds are to each other, from what they share
// and what moved.
func TestSummary(t *testing.T) {
	c := gen.Builds(11)
	pdb := `feature:pe.pdb_path=C:\src\agent\Release\agent.pdb`
	x, y := input(t, c.A), input(t, c.B)
	x.Keys, y.Keys = []string{pdb, "feature:pe.imphash=aa"}, []string{pdb, "feature:pe.imphash=bb"}
	r, err := Run(t.Context(), x, y)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range r.Summary {
		got[f.Label] = f.Text
	}
	if !strings.Contains(got["same project"], `C:\src\agent\Release\agent.pdb`) {
		t.Errorf("no shared PDB path in the summary: %q", got)
	}
	if !strings.HasPrefix(got["size"], "both ") && !strings.Contains(got["size"], " larger") && !strings.Contains(got["size"], " smaller") {
		t.Errorf("the size line: %q", got["size"])
	}
	if got["strings"] == "" {
		t.Errorf("no strings line: %q", got)
	}
}

func TestLCS(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"", "", 0}, {"abc", "", 0}, {"", "abc", 0}, {"abc", "abc", 3}, {"abcdef", "abXdef", 5}, {"abcabba", "cbabac", 4}, {"xaxbxc", "abc", 3},
	} {
		key := func(s string) []uint64 {
			out := make([]uint64, len(s))
			for i := range s {
				out[i] = uint64(s[i])
			}
			return out
		}
		a, b := key(tc.a), key(tc.b)
		pairs, ok := lcs(a, b, 64)
		if !ok || len(pairs) != tc.want {
			t.Errorf("lcs(%q, %q): %d pairs %v, want %d", tc.a, tc.b, len(pairs), ok, tc.want)
		}
		pi, pj := -1, -1
		for _, p := range pairs {
			if p[0] <= pi || p[1] <= pj || a[p[0]] != b[p[1]] {
				t.Errorf("lcs(%q, %q): pair %v is out of order or unequal", tc.a, tc.b, p)
			}
			pi, pj = p[0], p[1]
		}
	}
	// Too different to align within the limit.
	if _, ok := lcs([]uint64{1, 2, 3, 4, 5, 6}, []uint64{7, 8, 9, 10, 11, 12}, 4); ok {
		t.Error("lcs aligned two runs further apart than its limit")
	}
}
