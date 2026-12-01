package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func pasteMsg(a *App, s string) {
	a.Update(tea.PasteMsg{Content: s})
	a.Render()
}

// TestPasteJumpBox: a bracketed paste lands in the jump box query, trimmed
// to one line, and the jump runs on Enter.
func TestPasteJumpBox(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	press(a, "ctrl+g")
	if !a.PaletteOpen() {
		t.Fatal("ctrl+g did not open the jump box")
	}
	q0 := a.palette.query
	pasteMsg(a, "0x40\r\n")
	if want := q0 + "0x40"; a.palette.query != want {
		t.Fatalf("query %q, want %q", a.palette.query, want)
	}
	if it := a.palette.items[0]; !it.runnable || it.Command != "jump.to" {
		t.Fatalf("first item %+v", it)
	}
	press(a, "enter")
	if a.PaletteOpen() || a.Hex().Cursor() != 0x40 {
		t.Errorf("after enter: open %v cursor %#x", a.PaletteOpen(), a.Hex().Cursor())
	}
}

// TestPastePalette: pasting into the command palette appends to the query.
func TestPastePalette(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	press(a, "ctrl+p")
	typeText(a, "cart")
	pasteMsg(a, " F-0001")
	if a.palette.query != "cart F-0001" {
		t.Errorf("query %q", a.palette.query)
	}
}

// TestPasteNote: a paste goes into the note editor's note, clipped to
// the note's limit.
func TestPasteNote(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	pressDrain(a, "c", "e")
	e := a.editor
	if e == nil {
		t.Fatal("no editor")
	}
	pasteMsg(a, "seen in\tUsbP\n")
	if e.note != "seen in UsbP" {
		t.Fatalf("note %q", e.note)
	}
	pasteMsg(a, strings.Repeat("é", maxNote))
	if len(e.note) > maxNote || !strings.HasPrefix(e.note, "seen in UsbP") {
		t.Errorf("note not clipped: %d bytes", len(e.note))
	}
}

// TestPasteWizardField: a paste goes into the wizard's field editor.
func TestPasteWizardField(t *testing.T) {
	a := newApp(t, 98, 22)
	a.wizEdit = &wizEditor{label: "description", value: "code of "}
	pasteMsg(a, "sub_4015b2\n")
	if a.wizEdit.value != "code of sub_4015b2" {
		t.Errorf("value %q", a.wizEdit.value)
	}
}

// TestPasteNoInput: with no text input open a paste does nothing, so
// pasted text never runs commands.
func TestPasteNoInput(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 98, 22, nil)
	before := a.Hex().Cursor()
	pasteMsg(a, "G:q")
	if a.PaletteOpen() || a.Hex().Cursor() != before {
		t.Errorf("paste with no input: palette %v cursor %#x", a.PaletteOpen(), a.Hex().Cursor())
	}
}

func TestPasteText(t *testing.T) {
	for in, want := range map[string]string{
		"fn:sub_4015b2\n": "fn:sub_4015b2",
		"  a\r\nb\tc  ":   "  a  b c",
		"x\x1b[31my\x00z": "x[31myz",
		"\xff\xfeok":      "ok",
		"\n\n":            "",
		"  fn:x":          "  fn:x",
		"va:4015b2":       "va:4015b2",
	} {
		if got := pasteText(in); got != want {
			t.Errorf("pasteText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := clipRunes("aé", 2); got != "a" {
		t.Errorf("clipRunes split a rune: %q", got)
	}
}

// TestPasteLeadingSpace: an empty box drops a paste's leading whitespace,
// a box with text keeps it.
func TestPasteLeadingSpace(t *testing.T) {
	a := newApp(t, 98, 22)
	a.wizEdit = &wizEditor{label: "name"}
	pasteMsg(a, "  MAL_Win_UsbP\n")
	pasteMsg(a, " Code")
	if a.wizEdit.value != "MAL_Win_UsbP Code" {
		t.Errorf("value %q", a.wizEdit.value)
	}
}
