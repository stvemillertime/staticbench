package bench

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/tui"
)

// TestBudgetMutatePicker: with 50 strings in the
// mutation picker and every mutation picked (over the cap: the counts
// say so), a key typed in the strings and a move in the list redraw
// inside the keystroke budget. The counts over every string and the
// rule are made in jobs, so a key costs the editor, the preview of one
// row over the first strings and the frame.
func TestBudgetMutatePicker(t *testing.T) {
	budgetTest(t)
	s := openedApp(t)
	run := func(c tea.Cmd) {
		for c != nil {
			m := c()
			if m == nil {
				return
			}
			_, c = s.App.Update(m)
		}
	}
	key := func(k string) tea.KeyPressMsg {
		switch k {
		case "tab":
			return tea.KeyPressMsg{Code: tea.KeyTab}
		case "backspace":
			return tea.KeyPressMsg{Code: tea.KeyBackspace}
		case "down":
			return tea.KeyPressMsg{Code: tea.KeyDown}
		case "up":
			return tea.KeyPressMsg{Code: tea.KeyUp}
		}
		return tea.KeyPressMsg{Code: rune(k[0]), Text: k}
	}
	run(s.App.Run("rule.mutate", tui.Args{}))
	var in []string
	for i := range 50 {
		in = append(in, fmt.Sprintf("BenchmarkString%02d.example", i))
	}
	_, c := s.App.Update(tea.PasteMsg{Content: strings.Join(in, "\n")})
	run(c)
	_, c = s.App.Update(key("tab")) // the list
	run(c)
	_, c = s.App.Update(key("a")) // every mutation
	run(c)
	if got, open := s.App.MutatePickerOpen(); !open || len(got) != 50 {
		t.Fatalf("picker: open %v, %d strings", open, len(got))
	}
	_ = s.App.View()

	down := false
	got := p95(t, 300, func() error {
		k := key("up")
		if down = !down; down {
			k = key("down")
		}
		s.App.Update(k)
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "KeystrokeMutateList", got, keystrokeBudget)

	s.App.Update(key("tab"))
	s.App.Update(key("tab")) // back to the strings
	typed := false
	got = p95(t, 300, func() error {
		k := key("backspace")
		if typed = !typed; typed {
			k = key("x")
		}
		s.App.Update(k) // its counts' job is not run: the runtime runs it off the UI goroutine
		_ = s.App.View()
		return nil
	})
	assertBudget(t, "KeystrokeMutateType", got, keystrokeBudget)
	if !strings.Contains(s.App.View().Content, "Mutations · 50 strings") {
		t.Error("the picker is not on screen")
	}
}
