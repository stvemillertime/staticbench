package tui

import (
	"strings"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
)

// paste routes a bracketed paste to the open text input: the rule text
// editor (lines kept), the note editor's
// note, the wizard's field editor, or the palette and jump box query. With
// no input open the paste is dropped, so pasted text never runs commands.
func (a *App) paste(m tea.PasteMsg) tea.Cmd {
	if a.mutPick != nil {
		return a.mutPaste(m.Content) // the strings keep their lines
	}
	if a.textEdit != nil {
		a.textEdit.ed.Insert(m.Content) // the rule text keeps the lines
		a.textChanged()
		return nil
	}
	s := pasteText(m.Content)
	if strings.TrimSpace(s) == "" {
		return nil
	}
	// add appends s to an input, dropping leading whitespace into an
	// empty one (a copied line's indent) and keeping it mid-text.
	add := func(cur string, limit int) string {
		t := s
		if cur == "" {
			t = strings.TrimLeft(t, " ")
		}
		return cur + clipRunes(t, limit-len(cur))
	}
	switch {
	case a.filter != nil: // the search being typed
		f := a.filter.v
		f.SetFilter(add(f.Filter(), maxPasteQuery), true)
	case a.recipeEd != nil:
		return a.recipePaste(s)
	case a.xor != nil: // a list: nothing to paste into
	case a.editor != nil:
		a.editor.note = add(a.editor.note, maxNote)
	case a.wizEdit != nil:
		a.wizEdit.value = add(a.wizEdit.value, maxWizValue)
	case a.menu != nil:
	case a.jump != nil:
		a.jump.query = add(a.jump.query, maxPasteQuery)
		a.jumpFilter()
	case a.palette != nil:
		p := a.palette
		p.query = add(p.query, maxPasteQuery)
		p.filter()
	case a.picker != nil: // a pasted path
		a.picker.query = add(a.picker.query, maxPasteQuery)
		return a.pickerRefresh()
	}
	return nil
}

// maxPasteQuery bounds what a paste adds to the palette query.
const maxPasteQuery = 4096

// pasteText makes pasted text one line: CR, LF and tabs become spaces,
// other control characters and invalid UTF-8 are dropped, and trailing
// whitespace (a copied line's newline) is trimmed.
func pasteText(s string) string { return strings.TrimRight(cleanLine(s), " ") }

// cleanLine makes s one line: CR, LF and tabs become spaces, other control
// characters and invalid UTF-8 are dropped.
func cleanLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r):
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// clipRunes returns the longest prefix of s of at most n bytes that ends on
// a rune boundary.
func clipRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
