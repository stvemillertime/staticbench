package bench

import (
	"fmt"
	"testing"
	"time"

	"staticbench/internal/bus"
	"staticbench/internal/disasm"
	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
	disview "staticbench/internal/tui/views/dis"
	"staticbench/internal/tui/views/hex"
	"staticbench/internal/tui/views/hoods"
	"staticbench/internal/tui/views/strs"
	"staticbench/internal/tui/views/structure"
	"staticbench/testdata/gen"
)

// The Analysis page's search: a letter typed in a
// view's search, and the frame after it, are a keystroke. Where the
// answer is not (100,000 strings read again, a file of hundreds of
// megabytes scanned), the work is a job and the keystroke and the frame
// that takes its result are each inside the budget.

// later is a views.Async that keeps the jobs for the test to run: work
// off the clock (it is off the UI goroutine in the app), and apply on it.
type later struct{ jobs []func() func() }

func (l *later) async(_ string, work func() func()) { l.jobs = append(l.jobs, work) }

// run does the jobs' work and returns their applies.
func (l *later) run() (applies []func(), took time.Duration) {
	start := time.Now()
	for _, w := range l.jobs {
		applies = append(applies, w())
	}
	l.jobs = l.jobs[:0]
	return applies, time.Since(start)
}

var searchTyped = []string{"b", "bu", "bud", "budg", "budget-string-0001", "string 77", "zzz", ""}

// TestBudgetSearchStrings: 100,000 strings. The rebuild of the table is
// a job from 20,000 on, so the typed letter and the frame are inside the
// budget, and so is the frame that takes the job's rows.
func TestBudgetSearchStrings(t *testing.T) {
	budgetTest(t)
	const n = 100_000
	id := evidence.BufferID{9}
	st := session.NewStore(id, 64<<20)
	var batch []evidence.Evidence
	for i := range n {
		text := fmt.Sprintf("budget-string-%06d", i)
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
	ctx := views.Context{W: 200, H: 60, Tokens: theme.Resolve(theme.MonoTheme()), Focused: true}
	v.Render(ctx) // folds every string in (the open's cost, not a keystroke's)
	var l later
	v.SetAsync(l.async)
	var keys, lands []time.Duration
	var slowest time.Duration
	for i := range 40 {
		q := searchTyped[i%len(searchTyped)]
		start := time.Now()
		v.SetFilter(q, true)
		_ = v.Render(ctx)
		keys = append(keys, time.Since(start))
		applies, took := l.run()
		slowest = max(slowest, took)
		start = time.Now()
		for _, apply := range applies {
			apply()
		}
		_ = v.Render(ctx)
		lands = append(lands, time.Since(start))
		if c := v.SearchCount(); c.Busy || q == "zzz" && c.Shown != 0 || q == "" && c.Shown != n || q == "budget-string-0001" && c.Shown != 100 {
			t.Fatalf("%q lists %+v", q, c)
		}
	}
	t.Logf("the slowest rebuild of 100,000 strings, in its job: %v", slowest)
	assertBudget(t, "Strings search over 100,000: a letter typed", percentile95(keys), keystrokeBudget)
	assertBudget(t, "Strings search over 100,000: the frame that takes the rows", percentile95(lands), keystrokeBudget)
}

// TestBudgetSearchHex: a 256 MiB buffer. The scan is a job; the typed
// letter, the frame while it runs, the frame that takes the matches and
// a step through them are each inside the budget.
func TestBudgetSearchHex(t *testing.T) {
	budgetTest(t)
	data := make([]byte, 256<<20)
	copy(data, gen.Random(1<<20, 11))
	for o := 1 << 20; o < len(data); o += 1 << 20 { // not zeros: a megabyte of noise, over and over
		copy(data[o:], data[:1<<20])
	}
	for o := 4096; o < len(data); o += 8 << 20 {
		copy(data[o:], "http://budget.example/gate")
	}
	v := hex.New(data)
	ctx := views.Context{W: 160, H: 48, Tokens: theme.Resolve(theme.Mocha()), Focused: true}
	v.Render(ctx)
	var l later
	v.SetAsync(l.async)
	var keys, lands, steps []time.Duration
	var slowest time.Duration
	for i, q := range []string{"ht", "htt", "http", "http:", "budget.example", "{68 74 74 70 3a}", "68 74 74 70", "zzzzzz"} {
		start := time.Now()
		v.SetFilter(q, true)
		_ = v.Render(ctx)
		keys = append(keys, time.Since(start))
		if c := v.SearchCount(); !c.Busy {
			t.Fatalf("%q: the scan is not a job: %+v", q, c)
		}
		applies, took := l.run()
		slowest = max(slowest, took)
		start = time.Now()
		for _, apply := range applies {
			apply()
		}
		_ = v.Render(ctx)
		lands = append(lands, time.Since(start))
		c := v.SearchCount()
		if c.Busy || (q == "zzzzzz") != (c.Shown == 0) {
			t.Fatalf("%q found %+v", q, c)
		}
		for range 5 {
			start = time.Now()
			found := v.FindStep(1 - 2*(i%2))
			_ = v.Render(ctx)
			steps = append(steps, time.Since(start))
			if found != (c.Shown > 0) {
				t.Fatalf("%q: a step found %v, with %+v", q, found, c)
			}
		}
	}
	t.Logf("the slowest scan of 256 MiB, in its job: %v", slowest)
	assertBudget(t, "Hex search over 256 MiB: a letter typed", percentile95(keys), keystrokeBudget)
	assertBudget(t, "Hex search over 256 MiB: the frame that takes the matches", percentile95(lands), keystrokeBudget)
	assertBudget(t, "Hex search over 256 MiB: a step to the next match", percentile95(steps), keystrokeBudget)
}

// TestBudgetSearchLists: a tree of 6,000 rows (Structures), 5,000 ranked
// functions (Functions) and a listing of 65,536 lines (Dis, after the
// first letter, which reads the listing once).
func TestBudgetSearchLists(t *testing.T) {
	budgetTest(t)
	tk := theme.Resolve(theme.Mocha())
	ctx := views.Context{W: 160, H: 48, Tokens: tk, Focused: true}

	root := &structure.Node{Label: "PE32+", Open: true}
	for i := range 60 {
		br := &structure.Node{Label: fmt.Sprintf("table %02d", i), Open: i%2 == 0}
		for k := range 100 {
			br.Children = append(br.Children, &structure.Node{Label: fmt.Sprintf("entry_%02d_%03d", i, k),
				Cells: []string{fmt.Sprintf("%#x", i*4096+k*16), "r-x"}, Detail: "budget row"})
		}
		root.Children = append(root.Children, br)
	}
	sv := structure.New(func() *session.Store { return nil }, false)
	sv.SetTree(root, "")
	sv.Render(ctx)
	typed := []string{"e", "en", "entry_1", "entry_17_04", "table 3", "r-x 0x1f", "zzz", ""}
	i := 0
	assertBudget(t, "Structures search over 6,000 rows: a letter typed", p95(t, 40, func() error {
		sv.SetFilter(typed[i%len(typed)], true)
		i++
		_ = sv.Render(ctx)
		return nil
	}), keystrokeBudget)

	st := hoods.State{Ver: 1, Total: 20000}
	for i := range 5000 {
		st.Rows = append(st.Rows, hoods.Row{Func: views.FuncRef{VA: 0x140001000 + uint64(i)*0x40, Label: fmt.Sprintf("sub_%x", 0x140001000+i*0x40)},
			Boundary: ".pdata", Score: float64(i%97) / 3, Rare: i % 4, Plain: i % 9, Imports: i % 5, Why: fmt.Sprintf("VirtualAlloc, CreateMutexW, %d rare strings", i%4)})
	}
	hv := hoods.New(func() hoods.State { return st }, func(views.FuncRef) []hoods.Member { return nil })
	hv.Render(ctx)
	typed = []string{"s", "su", "sub_14000", "sub_140001f", "mutex pdata", "0x14000", "zzz", ""}
	i = 0
	assertBudget(t, "Functions search over 5,000 rows: a letter typed", p95(t, 40, func() error {
		hv.SetFilter(typed[i%len(typed)], true)
		i++
		_ = hv.Render(ctx)
		return nil
	}), keystrokeBudget)

	d, ok := disasm.For("x86_64")
	if !ok {
		t.Fatal("no x86_64 decoder")
	}
	code := gen.Random(1<<20, 5)
	l := disasm.Linear(d, code, nil, 0, int64(len(code)), 0)
	dv := disview.New()
	dv.SetListing(&l, "budget", 0)
	dv.Render(ctx)
	start := time.Now()
	dv.SetFilter("m", true)
	_ = dv.Render(ctx)
	t.Logf("Dis: the first letter over %d lines (reads the listing once): %v", len(l.Lines), time.Since(start))
	typed = []string{"mo", "mov", "mov e", "mov eax", "call", "0x1f", "zzz", "m"}
	i = 0
	assertBudget(t, fmt.Sprintf("Dis search over %d lines: a letter typed", len(l.Lines)), p95(t, 40, func() error {
		dv.SetFilter(typed[i%len(typed)], true)
		i++
		_ = dv.Render(ctx)
		return nil
	}), keystrokeBudget)
	assertBudget(t, "Dis search: a step to the next match", p95(t, 40, func() error {
		dv.FindStep(1)
		_ = dv.Render(ctx)
		return nil
	}), keystrokeBudget)
}
