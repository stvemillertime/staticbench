package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/theme"
	"staticbench/internal/tui/splash"
)

// The opening animation. The analyst: "an ASCII art
// animation when staticbench is first opened … a weight lifter on a bench
// press with a massive amount on the bar … The lifter unracks it, but
// doesn't press it, just holds it … and then after a couple seconds they
// re-rack it. It needs to be quick, but not too quick. And this can be
// disabled in the settings."
//
// It plays over the whole screen when the app starts (Options.Splash, from
// ui.toml's splash), for splash.Length, and again on "splash.play". Any key
// or click ends it and does nothing else; the app under it is already
// running, opening the file and starting its engines. A screen too small
// for it skips it. Settings switches it on or off (settings.splash).

// intro is the animation while it plays.
type intro struct {
	start time.Time
	ticks int // ticks seen: the animation is never slower than Tick a frame
	gen   int // which play this is, so a tick of an earlier one is dropped
}

// at is how far the animation is: the clock's time since the start, or
// the ticks' if that is more (a clock that stands still does not hold it
// on the screen).
func (in *intro) at(now time.Time) time.Duration {
	return max(now.Sub(in.start), time.Duration(in.ticks)*splash.Tick)
}

type introTickMsg struct{ gen int }

func introCommands() []Command {
	return []Command{
		{
			ID: "splash.play", Title: "Play the bench-press animation now",
			Bindings: []Binding{{Keys: []string{"ctrl+w !"}, Short: "Play the bench press"}},
			Run:      (*App).cmdSplashPlay, Keep: true,
		},
		{
			ID: "settings.splash", Title: "Settings: the bench-press animation when staticbench starts, on or off (kept in ui.toml)",
			Bindings: []Binding{{Keys: []string{"ctrl+w ~"}, Short: "Bench press on or off"}},
			Run:      (*App).cmdSplashToggle, Keep: true,
		},
	}
}

// startIntro starts a play of the animation and returns its first tick.
func (a *App) startIntro() tea.Cmd {
	a.introGen++
	a.intro = &intro{start: a.now(), gen: a.introGen}
	return a.introTick()
}

func (a *App) introTick() tea.Cmd {
	gen := a.intro.gen
	return tea.Tick(splash.Tick, func(time.Time) tea.Msg { return introTickMsg{gen: gen} })
}

// introTicked moves the animation on, or ends it when it has run.
func (a *App) introTicked(m introTickMsg) tea.Cmd {
	if a.intro == nil || a.intro.gen != m.gen {
		return nil
	}
	a.intro.ticks++
	if a.intro.at(a.now()) >= splash.Length {
		a.intro = nil
		return nil
	}
	return a.introTick()
}

// introFits is whether the screen has room for the animation.
func (a *App) introFits() bool { return a.w >= splash.W && a.h >= splash.H }

// introLayer is the animation over the whole screen, centered.
func (a *App) introLayer() *layer {
	tk := a.tk
	frame := splash.At(a.intro.at(a.now()))
	left := (a.w - splash.W) / 2
	top := (a.h - splash.H) / 2
	blank := strings.Repeat(" ", a.w)
	var b strings.Builder
	for y := range a.h {
		if y > 0 {
			b.WriteByte('\n')
		}
		i := y - top
		if i < 0 || i >= len(frame) {
			b.WriteString(tk.Render(theme.Text, blank))
			continue
		}
		b.WriteString(tk.Render(theme.Text, strings.Repeat(" ", left)))
		for _, s := range frame[i] {
			b.WriteString(tk.Render(s.Role, s.Text))
		}
		b.WriteString(tk.Render(theme.Text, strings.Repeat(" ", max(a.w-left-splash.W, 0))))
	}
	return newLayer(tk.Paint(b.String(), theme.FillBase)).X(0).Y(0).Z(90).ID("splash")
}

func (a *App) cmdSplashPlay(Args) tea.Cmd {
	if !a.introFits() {
		a.status = fmt.Sprintf("the opening animation needs a screen of at least %d×%d", splash.W, splash.H)
		return nil
	}
	return a.startIntro()
}

func (a *App) cmdSplashToggle(Args) tea.Cmd {
	s := &a.set
	on := !s.ui.SplashOn()
	if on {
		s.ui.Splash = nil // the default
		a.status = "the opening animation plays when staticbench starts (ctrl+w ! plays it now)"
	} else {
		off := false
		s.ui.Splash = &off
		a.status = "the opening animation is off: staticbench starts straight to work (ctrl+w ! still plays it)"
	}
	a.saveUI()
	return nil
}
