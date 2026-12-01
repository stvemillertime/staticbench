package bench

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cases"
	"staticbench/internal/evidence"
	"staticbench/internal/tui"
)

// The keystrokes on the evidence-dense pool at 160×48 with a cart of 200
// items (100 on indexed evidence keys, 100 selections spread over the
// first 64 KB, so the hex rows paint them), loaded from cases/ at open:
// moving in hex, and n (the Evidence panel's ● lookup and the
// Inspector's item lines).

const benchCartItems = 200

var (
	keyEsc = key(tea.KeyEscape, "", 0)
	keyOne = key('1', "1", 0)
	keyX   = key('x', "x", 0)
)

// cartItemsApp is evidenceApp with a 200-item cart for its sample.
func cartItemsApp(tb testing.TB) *tui.Session {
	tb.Helper()
	p := pePath(tb)
	data, err := os.ReadFile(p) //nolint:gosec // the benchmark's own fixture
	if err != nil {
		tb.Fatal(err)
	}
	id := evidence.BufferID(sha256.Sum256(data))
	_, keys := prevalenceIndex(tb)
	st := cases.Open(filepath.Join(tb.TempDir(), "cases"))
	now := time.Unix(1_700_000_000, 0)
	c := cases.New(id, now)
	for i := range benchCartItems {
		f := evidence.CartItem{Note: "bench item"}
		if i%2 == 0 {
			f.Key = keys[i%len(keys)]
		} else {
			f.Span = &evidence.Span{BufferID: id, Offset: int64(i) * 320, Length: 24, Label: "selection"}
		}
		c.Add(f, now)
	}
	if err := st.Save(c, 1); err != nil {
		tb.Fatal(err)
	}
	s := evidenceAppsWith(tb, st, p)
	if n := len(s.App.CaseItems()); n != benchCartItems {
		tb.Fatalf("case loaded %d items", n)
	}
	return s
}

func TestBudgetCartItemKeystrokes(t *testing.T) {
	budgetTest(t)
	s := cartItemsApp(t)
	step := func(k tea.KeyPressMsg) func() error {
		return func() error { s.App.Update(k); _ = s.App.View(); return nil }
	}
	// Hex j over rows with carted spans painted.
	got := p95(t, 500, step(keyDown))
	assertBudget(t, "KeystrokeHexWithCartItems", got, keystrokeBudget)
	// n: the Evidence panel (● per row) and the Inspector's items.
	got = p95(t, 500, step(keyN))
	assertBudget(t, "KeystrokeEvidenceStepWithCartItems", got, keystrokeBudget)
}
