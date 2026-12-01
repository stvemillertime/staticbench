package bench

import (
	"fmt"
	"testing"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/publish"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	libview "staticbench/internal/tui/views/library"
)

// A library of 10,000 rules ("eventually my library of rules
// will be massive"): a letter typed in the filter, and a change of the
// sort order, each rebuild the list and draw a frame inside a keystroke.
func bigLibrary(n int) libview.State {
	es := make([]publish.Entry, n)
	for i := range es {
		strain := fmt.Sprintf("strain%03d", i%400)
		es[i] = publish.Entry{
			Rule: fmt.Sprintf("MAL_Win_%s_%05d", strain, i), File: strain + "/rule.yar",
			TTP: []string{"T1055", "T1027"}, Version: fmt.Sprint(1 + i%9), Author: "analyst", Description: "a generated rule for the budget",
			State: publish.StatePass, HasPrev: true, Prev: evidence.Prevalence{MalFiles: i % 977, GoodFiles: i % 3},
			Commit: fmt.Sprintf("abc%04x 2026-%02d-%02d publish", i, 1+i%12, 1+i%28),
			Text:   fmt.Sprintf("rule MAL_Win_%s_%05d\n{\n    strings:\n        $s1 = \"gate_%05d\" wide\n        $s2 = \"cfg_%s\"\n    condition:\n        is_pe and all of them\n}\n", strain, i, i, strain),
		}
	}
	return libview.State{Ver: 1, Entries: es}
}

func TestBudgetLibrary10k(t *testing.T) {
	budgetTest(t)
	st := bigLibrary(10_000)
	v := libview.New(func() libview.State { return st })
	tk := theme.Resolve(theme.Mocha())
	c := views.Context{W: 158, H: 44, Focused: true, Tokens: tk}
	_ = v.Render(c) // the first frame builds the text that is searched
	filters := []string{"g", "ga", "gat", "gate", "gate_0", "gate_00", "strain123 t1055", ""}
	i := 0
	assertBudget(t, "Library of 10,000 rules: a letter typed in the filter", p95(t, 40, func() error {
		v.SetFilter(filters[i%len(filters)], true)
		i++
		_ = v.Render(c)
		return nil
	}), keystrokeBudget)
	v.SetFilter("", false)
	assertBudget(t, "Library of 10,000 rules: the next sort order", p95(t, 40, func() error {
		v.CycleSort()
		_ = v.Render(c)
		return nil
	}), keystrokeBudget)
	if v.Shown() != 10_000 {
		t.Errorf("%d of 10,000 rules listed", v.Shown())
	}
	// The first frame, which lowercases every rule's text, is not a
	// keystroke: it is the Library opening.
	start := time.Now()
	v2 := libview.New(func() libview.State { return st })
	v2.SetFilter("gate", false)
	_ = v2.Render(c)
	t.Logf("Library of 10,000 rules: first filtered frame %v", time.Since(start))
}
