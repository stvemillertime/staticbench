package bench

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"staticbench/internal/bus"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/strs"
)

// TestBudgetStringsFLOSSTags is the keystroke budget (16 ms) for the
// Strings view with FLOSS 4's tags column and chips over 100,000 strings,
// each with FLOSS's static child: the column is drawn
// for the visible rows only, and stepping a FLOSS chip refilters the
// table within it too.
func TestBudgetStringsFLOSSTags(t *testing.T) {
	budgetTest(t)
	const n = 100_000
	id := evidence.BufferID{7}
	st := session.NewStore(id, 64<<20)
	tags := []string{"", "#common", "#common #winapi", "#code", "#capa", "#reloc", "#zlib"}
	var batch []evidence.Evidence
	for i := range n {
		text := fmt.Sprintf("budget-string-%06d", i)
		e := evidence.New(evidence.StringValueKey(evidence.EncASCII, text), "strx", text)
		e.Meta = map[string]string{"type": "static", "encoding": evidence.EncASCII}
		sp := evidence.Span{BufferID: id, Offset: int64(i) * 32, Length: int64(len(text))}
		e.Spans = []evidence.Span{sp}
		m := map[string]string{"section": ".rdata"}
		if tg := tags[i%len(tags)]; tg != "" {
			m["tags"] = tg
		}
		e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "static", Meta: m, Spans: []evidence.Span{sp}}}
		batch = append(batch, e)
		if len(batch) == 5000 {
			st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Evidence: batch})
			batch = nil
		}
	}
	st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Evidence: batch, Done: true})
	v := strs.New(func() *session.Store { return st }, 64<<20, false)
	carted := map[string]bool{} // the cart's ●: a lookup a row, as the tab's
	for i := 0; i < n; i += 97 {
		carted[evidence.StringValueKey(evidence.EncASCII, fmt.Sprintf("budget-string-%06d", i)).String()] = true
	}
	v.SetCarted(func(k string) bool { return carted[k] })
	ctx := views.Context{W: 200, H: 60, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true}
	v.Render(ctx) // folds every string in (the open's cost, not a keystroke's)
	if !v.HasFLOSS() {
		t.Fatal("no FLOSS chips")
	}
	var ds []time.Duration
	for range 200 {
		start := time.Now()
		v.Move(0, 1)
		v.Render(ctx)
		ds = append(ds, time.Since(start))
	}
	slices.Sort(ds)
	assertBudget(t, "Strings keystroke with FLOSS tags, 100k strings", percentile95(ds), keystrokeBudget)
	if d := v.Drawn(); d == 0 || d > ctx.H {
		t.Errorf("drew %d rows", d)
	}

	// A chip step refilters the whole table: off the UI goroutine in the
	// App (views.Async) above 20,000 strings; here, synchronously, it is
	// held to a frame budget of its own.
	ds = ds[:0]
	for range 10 {
		start := time.Now()
		v.StepFLOSS(strs.ChipTags, 1)
		v.Render(ctx)
		ds = append(ds, time.Since(start))
	}
	slices.Sort(ds)
	assertBudget(t, "Strings FLOSS tags chip step, 100k strings (synchronous)", percentile95(ds), flossChipBudget)
}

// flossChipBudget is a FLOSS chip's refilter of 100,000 strings on the
// goroutine that asks (the App runs it in a job above 20,000).
const flossChipBudget = 250 * time.Millisecond

// TestBudgetStringsWrapped is the keystroke budget (16 ms) for the
// Strings view with [wrap] on over 100,000 strings,
// one in eight of them long (300 characters to 60,000): only the rows on
// the screen are measured and cut, and a string no further than its
// first 2,000 characters.
func TestBudgetStringsWrapped(t *testing.T) {
	budgetTest(t)
	const n = 100_000
	id := evidence.BufferID{8}
	st := session.NewStore(id, 64<<20)
	var batch []evidence.Evidence
	for i := range n {
		text := fmt.Sprintf("budget-string-%06d", i)
		switch {
		case i%64 == 7:
			text += strings.Repeat("QUJDREVGR0hJSktMTU5PUA==", 2500) // a 60 KB blob
		case i%8 == 3:
			text += strings.Repeat(" a long string\twith a tab", 12)
		}
		e := evidence.New(evidence.StringValueKey(evidence.EncASCII, text), "strx", text)
		e.Meta = map[string]string{"type": "static", "encoding": evidence.EncASCII}
		e.Spans = []evidence.Span{{BufferID: id, Offset: int64(i) * 32, Length: int64(len(text))}}
		batch = append(batch, e)
		if len(batch) == 5000 {
			st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Evidence: batch})
			batch = nil
		}
	}
	st.Apply(bus.EvidenceBatch{Buffer: id, Engine: "strings", Evidence: batch, Done: true})
	v := strs.New(func() *session.Store { return st }, 64<<20, false)
	v.SetWrap(func() bool { return true })
	for _, ctx := range []views.Context{
		{W: 200, H: 60, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true},
		{W: 60, H: 60, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true}, // beside the Inspector: the next lines have the row
		// A short list: a blob's 2,000 characters are
		// taller than it, and the keys read it a line at a time.
		{W: 60, H: 20, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true},
	} {
		v.Top()
		v.Render(ctx) // folds every string in (the open's cost, not a keystroke's)
		var ds []time.Duration
		for range 200 {
			start := time.Now()
			v.Move(0, 1)
			v.Render(ctx)
			ds = append(ds, time.Since(start))
		}
		for range 100 { // and the wheel, three lines a notch
			start := time.Now()
			v.Scroll(3)
			v.Render(ctx)
			ds = append(ds, time.Since(start))
		}
		slices.Sort(ds)
		assertBudget(t, fmt.Sprintf("Strings keystroke with wrap, 100k strings, %d×%d cells", ctx.W, ctx.H), percentile95(ds), keystrokeBudget)
		if d := v.Drawn(); d == 0 || d > ctx.H {
			t.Errorf("drew %d rows", d)
		}
	}
}
