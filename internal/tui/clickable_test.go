package tui

import (
	"strings"
	"testing"

	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestClickableLooksClickable checks what golden frames strip:
// a chip is drawn in a chip's role, a
// heading that sorts in a heading's, and neither is the dim text that a
// thing that cannot be clicked is drawn in.
func TestClickableLooksClickable(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	press(a, "2")
	tk := theme.Resolve(theme.Mocha())
	chip, _ := tk.SGR(theme.Chip)
	head, _ := tk.SGR(theme.Head)
	headOn, _ := tk.SGR(theme.HeadOn)
	// The compositor re-encodes SGR, so look at the views' own output.
	out := strsView(a, PanelCenter).Render(views.Context{W: 104, H: 40, Focused: true, Tokens: tk})
	for _, want := range []string{chip + " len≥5 ", chip + " kinds: all ", chip + " filter: all ", headOn + "offset▾", head + "kind", head + "len", head + "string"} {
		if !strings.Contains(out, want) {
			t.Errorf("the Strings view lacks %q:\n%q", want, strings.Join(strings.SplitN(out, "\n", 3)[:2], "\n"))
		}
	}
	ev := a.Panel(PanelEvidence).view().Render(views.Context{W: 40, H: 40, Tokens: tk})
	if n := strings.Count(ev, chip+" all "); n < 3 {
		t.Errorf("the Evidence headings have %d chips drawn as chips, want CAPA's, FEATURES' and STRINGS':\n%q", n, ev)
	}
	// A heading that folds, a "+N more" row
	// and a hint's label are links.
	link, _ := tk.SGR(theme.Link)
	for _, want := range []string{link + "CAPA", link + "FEATURES", link + "STRINGS", link + " +"} {
		if !strings.Contains(ev, want) {
			t.Errorf("the Evidence panel lacks %q:\n%q", want, ev)
		}
	}
	a.tk = tk
	if hl := a.hintLine(); !strings.Contains(hl, link+"go to it") {
		t.Errorf("a hint's label is not a link:\n%q", hl)
	}
}

// TestClickableRolesAreNotDim: in every theme with colour, a tab that is
// not showing, a chip and a heading that sorts each differ from dim text.
func TestClickableRolesAreNotDim(t *testing.T) {
	for _, n := range theme.Names() {
		th, _ := theme.Builtin(n)
		tk := theme.Resolve(th)
		dim, _ := tk.SGR(theme.Dim)
		text, _ := tk.SGR(theme.Text)
		for name, r := range map[string]theme.Role{"TabInactive": theme.TabInactive, "Chip": theme.Chip, "ChipOn": theme.ChipOn, "Head": theme.Head, "HeadOn": theme.HeadOn, "Link": theme.Link} {
			open, _ := tk.SGR(r)
			if th.Mono {
				if r != theme.Chip && open == "" { // a chip is its brackets
					t.Errorf("mono: %s is plain text", name)
				}
				continue
			}
			if open == dim || open == text {
				t.Errorf("%s: %s is drawn as dim or plain text", n, name)
			}
		}
	}
}
