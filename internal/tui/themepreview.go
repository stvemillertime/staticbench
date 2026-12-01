package tui

import (
	"slices"
	"strings"

	"staticbench/internal/theme"
	setview "staticbench/internal/tui/views/settings"
)

// The theme preview. In Settings, the cursor moved onto a
// theme's row puts that theme on the whole screen at once, and nothing is
// saved: leaving the row (another row, another page, another tab) or Esc
// puts the theme that is on back, and Enter or a click on the row keeps
// it (setTheme, which saves it through ui.toml's writer). The preview is
// a reconciler step, so every way the cursor is moved (keys, a click on
// the row's blank end, the jump prompt) previews alike; a scroll that
// drags the cursor along does not (scrolledPastThemes).

// themePreview is a theme put on for a look.
type themePreview struct {
	// on: name's theme is drawn, and kept/keptTk are the theme that is
	// on, put back when the preview ends.
	on     bool
	name   string
	kept   *theme.Theme
	keptTk *theme.Tokens
	// seen is the Settings cursor's row as the last step found it, so
	// the preview follows a move of the cursor, not the cursor standing
	// on a row: Esc, Enter and ] T leave it where it is.
	seen string
	// shown is whether Settings was showing at the last step. A row the
	// cursor is on because Settings opened, or because a job's message
	// changed the rows under it, is not a row the cursor was moved onto:
	// only a key, a click or the wheel in a Settings that was already
	// showing moves it (App.byHand).
	shown bool
}

// themeOn is the name of the theme that is on: the one a preview puts
// back, or the one drawn.
func (a *App) themeOn() string {
	if a.thPrev.on {
		return a.thPrev.keptTk.Name
	}
	return a.tk.Name
}

// wantThemePreview starts, moves or ends the preview from where the
// Settings cursor is (reconcilers).
func (a *App) wantThemePreview() {
	p := &a.thPrev
	shown := a.settingsShown()
	moved := shown && p.shown && a.byHand
	p.shown = shown
	row := ""
	if shown {
		if v, ok := a.panels[PanelCenter].view().(*setview.View); ok {
			if moved {
				row = v.CursorActNoSync()
			} else {
				row = v.CursorAct() // the rows as they are now, so the next move is told from them
			}
		}
	}
	if row == p.seen {
		return
	}
	p.seen = row
	if !moved { // the page opened or its rows changed under the cursor
		if p.on && row != "theme:"+p.name {
			a.endThemePreview()
		}
		return
	}
	name, isTheme := strings.CutPrefix(row, "theme:")
	if !isTheme || name == a.themeOn() {
		a.endThemePreview()
		return
	}
	i := slices.IndexFunc(a.set.themes, func(e theme.Entry) bool { return e.Name == name })
	if i < 0 || a.set.themes[i].Err != nil {
		a.endThemePreview()
		return
	}
	if !p.on {
		p.on, p.kept, p.keptTk = true, a.theme, a.tk
	}
	p.name = name
	th := a.set.themes[i].Theme
	a.theme, a.tk = th, theme.Resolve(th)
	a.set.ver++ // the rows' ● and "previewing"
	a.status = "previewing theme " + name + " · Enter keeps it · Esc or another row puts " + p.keptTk.Name + " back"
}

// endThemePreview puts the theme that is on back; false with no preview.
func (a *App) endThemePreview() bool {
	p := &a.thPrev
	if !p.on {
		return false
	}
	a.theme, a.tk = p.kept, p.keptTk
	p.on, p.name, p.kept, p.keptTk = false, "", nil, nil
	a.set.ver++
	if strings.HasPrefix(a.status, "previewing theme ") {
		a.status = "theme " + a.tk.Name
	}
	return true
}

// scrolledPastThemes is a scroll (the wheel, ctrl+e, ctrl+y) that may
// have dragged the Settings cursor along: the row it is on now is not
// previewed, so scrolling through THEME does not flash every theme, and
// a preview the cursor was dragged off ends.
func (a *App) scrolledPastThemes() {
	if !a.settingsShown() {
		return
	}
	v, ok := a.panels[PanelCenter].view().(*setview.View)
	if !ok {
		return
	}
	row := v.CursorActNoSync()
	if a.thPrev.on && row != "theme:"+a.thPrev.name {
		a.endThemePreview()
	}
	a.thPrev.seen = row
}

// keepThemePreview forgets the theme a preview would put back: setTheme
// has put the previewed one on for good.
func (a *App) keepThemePreview() {
	a.thPrev.on, a.thPrev.name, a.thPrev.kept, a.thPrev.keptTk = false, "", nil, nil
	a.set.ver++
}
