package bench

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/evidence"
	"staticbench/internal/tui"
)

// The cart budgets: a case whose 200 cart items are all in the detection
// cart (100 on indexed evidence keys, 50 short selections rendered as hex,
// 50 selections over MaxHex that need a region:sel hash) must not move
// the open's first paint (the cart's hashing and rule reads wait for it),
// and the cart's keystrokes stay inside 16 ms: hex j with the tray's cart
// summary, j in the Cart view (200 items), and c putting the byte under
// the hex cursor in the cart and taking it out again (every toggle
// rebuilds the items).

var (
	keyShiftC = key('C', "C", 0)
	keyC      = key('c', "c", 0)
)

// cartCase writes a 200-item case for the file at path and
// returns its store. keys are indexed evidence keys to put in it.
func cartCase(tb testing.TB, path string, keys []string) *cases.Store {
	tb.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // the benchmark's own fixture
	if err != nil {
		tb.Fatal(err)
	}
	id := evidence.BufferID(sha256.Sum256(data))
	st := cases.Open(filepath.Join(tb.TempDir(), "cases"))
	now := time.Unix(1_700_000_000, 0)
	c := cases.New(id, now)
	for i := range benchCartItems {
		f := evidence.CartItem{Note: "bench cart item"}
		switch {
		case i%2 == 0 && len(keys) > 0:
			f.Key = keys[i%len(keys)]
		case i%4 == 1:
			f.Span = &evidence.Span{BufferID: id, Offset: int64(i) * 320, Length: 24, Label: "selection"}
		default:
			f.Span = &evidence.Span{BufferID: id, Offset: int64(i) * 8192, Length: 4096, Label: "selection"}
		}
		c.Add(f, now)
	}
	if err := st.Save(c, 1); err != nil {
		tb.Fatal(err)
	}
	return st
}

// benchRules is a rule source that answers at once.
func benchRules(set, name string) (cart.RuleSource, error) {
	return cart.RuleSource{Text: fmt.Sprintf("rule %s { condition: true }", name), File: set + ".yar", Line: 1}, nil
}

// TestBudgetOpenFirstPaintCart is the open-path margin check
// (TestBudgetOpenFirstPaintEngines) with the 200-item cart case loaded:
// the cart adds only its count to the first frame.
func TestBudgetOpenFirstPaintCart(t *testing.T) {
	budgetTest(t)
	path := openPathPE(t)
	eng := realEngines(t)
	_, keys := prevalenceIndex(t)
	st := cartCase(t, path, keys)
	got := firstPaintP95(t, 40, path, func() tui.Options {
		return tui.Options{Engines: eng, Cases: st, RuleSource: benchRules}
	})
	assertMargin(t, "OpenFirstPaintCart", got, openMargin, openBudget)
}

// cartApp is evidenceApp with the 200-item cart case, its selection keys
// hashed and the Cart view built once.
func cartApp(tb testing.TB) *tui.Session {
	tb.Helper()
	p := pePath(tb)
	_, keys := prevalenceIndex(tb)
	s := evidenceAppsWith(tb, cartCase(tb, p, keys), p)
	if n := len(s.App.CartItems()); n != benchCartItems {
		tb.Fatalf("cart has %d items", n)
	}
	return s
}

func TestBudgetCartKeystrokes(t *testing.T) {
	budgetTest(t)
	s := cartApp(t)
	step := func(k tea.KeyPressMsg) func() error {
		return func() error { s.App.Update(k); _ = s.App.View(); return nil }
	}
	// Hex j: the tray draws the cart's summary every frame.
	got := p95(t, 500, step(keyDown))
	assertBudget(t, "KeystrokeHexWithCart", got, keystrokeBudget)
	// j in the Cart view: 200 items, only visible rows drawn.
	s.App.Update(keyShiftC)
	_ = s.App.View()
	if s.App.CartView() == nil {
		t.Fatal("C did not open the Cart view")
	}
	got = p95(t, 500, step(keyDown))
	assertBudget(t, "KeystrokeCartView", got, keystrokeBudget)
	// c in Hex: the byte under the cursor in and out of the cart, the
	// 200 items rebuilt for the tray each time.
	s.App.Update(keyOne)
	_ = s.App.View()
	got = p95(t, 500, step(keyC))
	assertBudget(t, "KeystrokeCartToggle", got, keystrokeBudget)
}

func BenchmarkCartToggle(b *testing.B) {
	s := cartApp(b)
	s.App.Update(keyOne)
	_ = s.App.View()
	b.ResetTimer()
	for range b.N {
		s.App.Update(keyC)
		_ = s.App.View()
	}
}
