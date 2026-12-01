package tui

import (
	"fmt"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/evidence"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
)

// The note editor: an overlay over one cart item with its note. e (or
// "Edit note…" in the item's menu, or the palette) opens it. Typing
// edits the note; Enter (or [save]) applies, Esc (or [cancel], or a
// click outside) leaves the note as it was.

// maxNote bounds a note (a sentence or two, not a report).
const maxNote = 512

type noteEditor struct {
	id   evidence.CartID
	note string
	rect layout.Rect
	// Clickable cells from the last frame, screen coordinates.
	hits []editorHit
}

type editorHit struct {
	y, x0, x1 int
	field     int // -1 save, -2 cancel (other editors: a field of theirs)
}

func hasItem(fs []evidence.CartItem, id evidence.CartID) bool {
	for i := range fs {
		if fs[i].ID == id {
			return true
		}
	}
	return false
}

func (a *App) openEditor(id evidence.CartID) {
	f, ok := a.cs.kase.Item(id)
	if !ok {
		return
	}
	a.keys.Reset()
	a.menu, a.palette = nil, nil
	a.editor = &noteEditor{id: id, note: f.Note}
}

// EditorOpen reports whether the note editor is showing, and on which
// cart item.
func (a *App) EditorOpen() (evidence.CartID, bool) {
	if a.editor == nil {
		return 0, false
	}
	return a.editor.id, true
}

// saveEditor applies the editor to its item.
func (a *App) saveEditor() {
	e := a.editor
	a.editor = nil
	f, ok := a.cs.kase.Item(e.id)
	if !ok {
		return
	}
	note := strings.TrimSpace(e.note)
	if note == f.Note {
		a.status = fmt.Sprintf("%v unchanged", f.ID)
		return
	}
	f.Note = note
	a.caseChanged(a.sampleTab)
	a.status = fmt.Sprintf("%v: note saved", f.ID)
}

func (a *App) cancelEditor() {
	a.editor = nil
	a.status = "edit cancelled"
}

func (a *App) editorKey(m tea.KeyPressMsg) tea.Cmd {
	e := a.editor
	switch m.String() {
	case "esc":
		a.cancelEditor()
	case "enter":
		a.saveEditor()
	case "backspace":
		if e.note != "" {
			_, n := utf8.DecodeLastRuneInString(e.note)
			e.note = e.note[:len(e.note)-n]
		}
	case "ctrl+u":
		e.note = ""
	case "space":
		if len(e.note) < maxNote {
			e.note += " "
		}
	default:
		if m.Text != "" && m.Mod&^tea.ModShift == 0 && len(e.note)+len(m.Text) <= maxNote {
			e.note += m.Text
		}
	}
	return nil
}

func (a *App) editorPress(m tea.Mouse) tea.Cmd {
	e := a.editor
	if !e.rect.Contains(m.X, m.Y) {
		a.cancelEditor() // a click outside closes the overlay
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	for _, h := range e.hits {
		if m.Y != h.y || m.X < h.x0 || m.X >= h.x1 {
			continue
		}
		if h.field == -1 {
			a.saveEditor()
		} else {
			a.cancelEditor()
		}
		return nil
	}
	return nil
}

// editorLayer draws the editor centred near the top, like the palette.
func (a *App) editorLayer() *layer {
	e := a.editor
	tk := a.tk
	f, _ := a.cs.kase.Item(e.id)
	w := min(64, a.w-2)
	inner := max(w-2, 4)
	x, y := (a.w-w)/2, a.headRows()+1
	const h = 4
	if y+h > a.h {
		y = max(a.h-h, 0)
	}
	e.rect = layout.Rect{X: x, Y: y, W: w, H: h}
	e.hits = e.hits[:0]
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }

	var b strings.Builder
	title := ansi.Truncate(fmt.Sprintf(" %v · %s ", e.id, a.targetLabel(f)), max(inner-1, 0), "…")
	b.WriteString(border("┌─") + tk.Render(theme.TitleFocus, title) +
		border(strings.Repeat("─", max(inner-1-ansi.StringWidth(title), 0))+"┐"))

	// line writes one inner row from (role, text) segments, recording the
	// clickable ones.
	type seg struct {
		role  theme.Role
		text  string
		field int // -1 save, -2 cancel, 0 not clickable
	}
	line := func(row int, segs ...seg) {
		var l strings.Builder
		col := 0
		for _, s := range segs {
			t := ansi.Truncate(s.text, max(inner-col, 0), "")
			if t == "" {
				continue
			}
			if s.field != 0 {
				e.hits = append(e.hits, editorHit{y: y + 1 + row, x0: x + 1 + col, x1: x + 1 + col + ansi.StringWidth(t), field: s.field})
			}
			l.WriteString(tk.Render(s.role, t))
			col += ansi.StringWidth(t)
		}
		b.WriteString("\n" + border("│") + l.String() + tk.Render(theme.Text, strings.Repeat(" ", max(inner-col, 0))) + border("│"))
	}
	const lead = "▸ note     "
	note := e.note + "▏"
	if room := inner - ansi.StringWidth(lead); ansi.StringWidth(note) > room && room > 1 {
		note = "…" + ansi.TruncateLeft(note, ansi.StringWidth(note)-room+1, "")
	}
	line(0, seg{role: theme.Text, text: lead}, seg{role: theme.Text, text: note})
	line(1, seg{role: theme.Text, text: "  "},
		seg{role: theme.StatusKey, text: "[enter] save", field: -1},
		seg{role: theme.Text, text: "  "},
		seg{role: theme.StatusKey, text: "[esc] cancel", field: -2})
	b.WriteString("\n" + border("└"+strings.Repeat("─", inner)+"┘"))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(30).ID("note-editor")
}
