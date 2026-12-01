package bench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/adapters/flosstest"
	"staticbench/internal/parsers"
	"staticbench/internal/session"
)

// cannedFLOSS is a FLOSS result for the 2 MB budget PE with n stack and n
// decoded strings whose code addresses lie in .text, plus n language
// strings and up to n of the file's own strings as FLOSS 4's tagged
// static strings: an upper bound on what FLOSS
// reports for a 2 MB sample.
func cannedFLOSS(tb testing.TB, data []byte, n int) string {
	tb.Helper()
	f, err := parsers.Parse(data)
	if err != nil {
		tb.Fatal(err)
	}
	var text uint64
	for _, s := range f.Sections {
		if s.Name == ".text" {
			text = s.Addr
		}
	}
	var stack, dec, lang []string
	static := flossStatic(data, n)
	for i := range n {
		fn := text + uint64(i%64)*16
		stack = append(stack, fmt.Sprintf(`{"encoding": "ASCII", "frame_offset": 8, "function": %d, "offset": 4, "original_stack_pointer": 1245000, "program_counter": %d, "stack_pointer": 1244992, "string": "stack-%06d"}`, fn, fn+4, i))
		dec = append(dec, fmt.Sprintf(`{"address": 4096, "address_type": "HEAP", "decoded_at": %d, "decoding_routine": %d, "encoding": "ASCII", "string": "decoded-%06d"}`, fn+8, fn, i))
		lang = append(lang, fmt.Sprintf(`{"encoding": "UTF-8", "offset": %d, "string": "VirtualAlloc"}`, 1024+i))
	}
	return fmt.Sprintf(`{"analysis": {"enable_decoded_strings": true, "enable_stack_strings": true, "enable_static_strings": true, "enable_tight_strings": true}, "metadata": {"imagebase": %d, "language": "", "version": "3.2.0"}, "strings": {"decoded_strings": [%s], "language_strings": [%s], "stack_strings": [%s], "static_strings": [%s], "tight_strings": []}}`,
		f.ImageBase, strings.Join(dec, ", "), strings.Join(lang, ", "), strings.Join(stack, ", "), strings.Join(static, ", "))
}

// TestBudgetFLOSSStreamed is "floss-go full run, 2 MB PE: 5 s, streamed;
// static strings first": parsing and mapping 30,000 FLOSS strings fits
// in the budget beside FLOSS's own time (the fake sleeps 1 s, standing in
// for it; the adapter does not control it). The static strings are the
// strings slot's (strx, in milliseconds,
// whatever FLOSS does): that they are there while a FLOSS install still
// runs is TestBudgetOpenEnginesWithStrings's check, and the install's
// adapter sends none of them. Upstream FLOSS itself is not run (it is
// slower than this budget on large samples).
func TestBudgetFLOSSStreamed(t *testing.T) {
	budgetTest(t)
	data := parsePE()
	path := filepath.Join(t.TempDir(), "s.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	flosstest.Canned(t, cannedFLOSS(t, data, 10_000))
	const flossTime = time.Second
	t.Setenv("FAKEFLOSS_SLEEP", flossTime.String())
	fl := adapters.NewFLOSS(adapters.FLOSSOptions{Binary: flosstest.Binary(t)})
	fl.Config() // the --version probe runs once per process, before any open
	buf := memBuf(data)
	d := p95(t, 5, func() error {
		n := 0
		err := fl.Run(context.Background(), buf, engine.Hints{Format: buf.Format, Path: path}, func(b engine.Batch) error {
			for _, e := range b.Evidence {
				if e.Source != fl.Source() {
					return fmt.Errorf("the install sent %q from %q", e.Value, e.Source)
				}
				n++
			}
			return nil
		})
		if err == nil && n == 0 {
			err = fmt.Errorf("no FLOSS evidence")
		}
		return err
	})
	assertBudget(t, "FLOSS adapter full run, 2 MB PE (FLOSS stand-in 1 s)", d, 5*time.Second)
}

// TestBudgetOpenEnginesWithStrings is the 1 s open budget (YARA-X,
// features and prevalence) with FLOSS still running in the same scheduler:
// the fake floss sleeps 30 s, and the open must not wait for it.
func TestBudgetOpenEnginesWithStrings(t *testing.T) {
	budgetTest(t)
	t.Setenv("FAKEFLOSS_SLEEP", "30s")
	fl := adapters.NewFLOSS(adapters.FLOSSOptions{Binary: flosstest.Binary(t)})
	fl.Config()
	sched, p, ui, _ := realPipelineWith(t, nil, fl)
	path := samplePath(t)
	// open returns the time until YARA-X, features and prevalence are in;
	// it then checks, untimed, that FLOSS is still running and the static
	// strings arrived meanwhile, and closes the tab (FLOSS is killed).
	open := func() (time.Duration, *session.Store, error) {
		buf, err := buffer.Open(path)
		if err != nil {
			return 0, nil, err
		}
		defer func() { _ = buf.Close() }()
		fin := make(chan struct{})
		start := time.Now()
		ui.mu.Lock()
		ui.store, ui.done, ui.outstanding, ui.finished = session.NewStore(buf.ID, buf.Size), 0, 0, fin
		ui.only, ui.slots = []string{adapters.SlotYara, adapters.SlotFeatures, adapters.SlotCapa}, 3
		store := ui.store
		ui.mu.Unlock()
		g := sched.NewGroup("tab")
		p.Analyze(g, engine.Foreground, buf, engine.Hints{Format: buf.Format, Path: path})
		defer func() { g.Cancel(); g.Wait() }()
		select {
		case <-fin:
		case <-time.After(10 * time.Second):
			return 0, nil, fmt.Errorf("open did not finish")
		}
		d := time.Since(start)
		for deadline := time.Now().Add(5 * time.Second); ; {
			ui.mu.Lock()
			st, _ := store.Status(adapters.FLOSSSlot(fl.Source()))
			n := len(store.StringEntries())
			ui.mu.Unlock()
			if st.Done {
				return 0, nil, fmt.Errorf("the install's status %+v: FLOSS should still be running", st)
			}
			if n > 0 {
				break
			}
			if time.Now().After(deadline) {
				return 0, nil, fmt.Errorf("no static strings while FLOSS runs")
			}
			time.Sleep(5 * time.Millisecond)
		}
		return d, store, nil
	}
	if _, _, err := open(); err != nil { // warm-up: loads the rule set
		t.Fatal(err)
	}
	ds := make([]time.Duration, 20)
	var st *session.Store
	for i := range ds {
		var err error
		if ds[i], st, err = open(); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(ds)
	d := ds[(len(ds)*95+99)/100-1] // as p95()
	ui.mu.Lock()
	checkOpenStore(t, st, false)
	ui.mu.Unlock()
	assertBudget(t, "OpenEngines with FLOSS running", d, time.Second)
}

// flossTagSets are the tags the budget's static strings cycle through.
var flossTagSets = []string{`[]`, `["#common"]`, `["#common", "#winapi"]`, `["#code"]`, `["#capa"]`, `["#reloc"]`, `["#zlib"]`}

// flossStatic is up to n of data's printable ASCII runs (6 bytes or
// more) as FLOSS 4 static strings, tagged, in a section.
func flossStatic(data []byte, n int) []string {
	var out []string
	for start, i := -1, 0; i <= len(data) && len(out) < n; i++ {
		if i < len(data) && data[i] >= 0x20 && data[i] < 0x7f && data[i] != '"' && data[i] != '\\' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && i-start >= 6 {
			out = append(out, fmt.Sprintf(`{"encoding": "ASCII", "offset": %d, "string": "%s", "tags": %s, "section": ".rdata", "structure": ""}`,
				start, data[start:i], flossTagSets[len(out)%len(flossTagSets)]))
		}
		start = -1
	}
	return out
}
