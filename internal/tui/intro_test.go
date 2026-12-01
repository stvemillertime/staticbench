package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/theme"
	"staticbench/internal/tui/splash"
	setview "staticbench/internal/tui/views/settings"
)

func introApp(t *testing.T, w, h int, c *clock, s SettingsOptions) *App {
	t.Helper()
	a, err := New(Options{Theme: theme.MonoTheme(), Now: c.now, Splash: true, Settings: s})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return a
}

func showing(a *App) bool {
	return strings.Contains(strings.Join(plain(a), "\n"), "any key or click skips")
}

// The animation covers the screen as the app starts, and ends by itself
// after splash.Length.
func TestIntroPlaysAndEnds(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	a := introApp(t, 120, 40, c, SettingsOptions{})
	if a.Init() == nil || !showing(a) {
		t.Fatalf("no animation at start:\n%s", strings.Join(plain(a), "\n"))
	}
	if strings.Contains(strings.Join(plain(a), "\n"), "Evidence") {
		t.Error("the app shows through the animation")
	}
	c.t = c.t.Add(splash.Length / 2)
	if cmd := a.introTicked(introTickMsg{gen: a.intro.gen}); cmd == nil || !showing(a) {
		t.Fatal("the animation ended halfway")
	}
	a.introTicked(introTickMsg{gen: a.intro.gen - 1}) // an earlier play's tick does nothing
	if a.intro == nil {
		t.Fatal("a stale tick ended it")
	}
	c.t = c.t.Add(splash.Length)
	if cmd := a.introTicked(introTickMsg{gen: a.intro.gen}); cmd != nil || a.intro != nil || showing(a) {
		t.Error("the animation did not end")
	}
}

// A clock that stands still does not keep it on the screen.
func TestIntroEndsByTicks(t *testing.T) {
	a := introApp(t, 120, 40, &clock{t: time.Unix(1_000_000, 0)}, SettingsOptions{})
	for range int(splash.Length/splash.Tick) + 1 {
		if a.intro == nil {
			break
		}
		a.introTicked(introTickMsg{gen: a.intro.gen})
	}
	if a.intro != nil {
		t.Error("still playing")
	}
}

// Any key or click ends it, and does nothing else.
func TestIntroSkip(t *testing.T) {
	for _, how := range []string{"key", "click"} {
		a := introApp(t, 120, 40, &clock{t: time.Unix(1_000_000, 0)}, SettingsOptions{})
		focus := a.focus
		if how == "key" {
			pressDrain(a, "ctrl+w") // a chord's first key: must not start the chord
			pressDrain(a, "l")
		} else {
			clickDrain(a, 2, 1, tea.MouseLeft)
			pressDrain(a, "esc")
		}
		if a.intro != nil || showing(a) {
			t.Errorf("%s: still playing", how)
		}
		if a.focus != focus || a.palette != nil || a.menu != nil {
			t.Errorf("%s: the skip did something: focus %s", how, a.focus)
		}
	}
}

// No room for it: the app at once.
func TestIntroTooSmall(t *testing.T) {
	a := introApp(t, splash.W-1, 30, &clock{t: time.Unix(1_000_000, 0)}, SettingsOptions{})
	if a.intro != nil || showing(a) {
		t.Error("played on a screen too small for it")
	}
	b := newApp(t, splash.W-1, 30)
	pressDrain(b, "ctrl+w", "!")
	if b.intro != nil || !strings.Contains(b.Status(), "needs a screen") {
		t.Errorf("ctrl+w ! on a small screen: %q", b.Status())
	}
}

// Off unless asked: New with no Splash plays nothing.
func TestIntroOffByDefault(t *testing.T) {
	if a := newApp(t, 120, 40); a.intro != nil {
		t.Error("played without Options.Splash")
	}
	if !(config.UI{}).SplashOn() {
		t.Error("ui.toml with no splash is off")
	}
}

// Settings → OPENING: Enter turns it off and on, ui.toml keeps it; the
// button and g ! play it; g ~ is the palette's and the menu's key.
func TestIntroSettings(t *testing.T) {
	home := t.TempDir()
	paths := config.PathsFor(home)
	a, err := New(Options{Theme: theme.MonoTheme(), Now: (&clock{t: time.Unix(1_000_000, 0)}).now, Settings: SettingsOptions{
		UIPath: paths.UIPath(), Home: paths, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 60})
	clickTool(t, a, "⚙")
	settle(a)
	v := a.Panel(PanelCenter).view().(*setview.View)
	if !v.Select("splash") || !hasLine(plain(a), " ● bench press      plays at start  ") {
		t.Fatalf("no bench press row:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "enter")
	if ui, err := config.ReadUI(paths.UIPath()); err != nil || ui.SplashOn() || ui.Splash == nil {
		t.Errorf("Enter: ui.toml %+v %v", ui, err)
	}
	if !hasLine(plain(a), "   bench press      does not play   ") {
		t.Errorf("the row still says on:\n%s", strings.Join(plain(a), "\n"))
	}
	pressDrain(a, "ctrl+w", "~")
	if ui, _ := config.ReadUI(paths.UIPath()); !ui.SplashOn() || ui.Splash != nil {
		t.Errorf("ctrl+w ~: ui.toml %+v", ui)
	}
	// [play it now], clicked.
	lines := plain(a)
	for y, l := range lines {
		if x := strings.Index(l, "play it now"); x >= 0 {
			_, c := a.Update(tea.MouseClickMsg{X: len([]rune(l[:x])), Y: y, Button: tea.MouseLeft})
			if a.intro == nil || c == nil {
				t.Fatal("[play it now] did not play it")
			}
			break
		}
	}
	a.intro = nil
	_, c := a.Update(keyMsg("ctrl+w"))
	drain(a, c)
	_, c = a.Update(keyMsg("!"))
	if a.intro == nil || c == nil {
		t.Error("ctrl+w ! did not play it")
	}
}

// Hovering the animation explains its caption, not the panel under it.
func TestIntroExplain(t *testing.T) {
	a := introApp(t, 120, 40, &clock{t: time.Unix(1_000_000, 0)}, SettingsOptions{})
	lines := plain(a)
	for y, l := range lines {
		if x := strings.Index(l, "any key"); x >= 0 {
			title, _, ok := a.explainAt(len([]rune(l[:x])), y)
			if !ok || title != "any key or click skips" {
				t.Errorf("hover on the caption: %q %v", title, ok)
			}
			return
		}
	}
	t.Fatal("no caption")
}
