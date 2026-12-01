package bench

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
	"staticbench/internal/tui/views"
	"staticbench/internal/wizard"
	"staticbench/internal/wizard/wizhome"
)

// The wizard budgets. Keystrokes in the wizard over the 200-item cart
// stay inside 16 ms: j (only visible rows drawn), ] t (a new template
// re-maps every item, renders the rule, validates the metadata and
// rebuilds the view's rows) and w x on a string. The live lint runs off
// the UI goroutine; its budget (wizard
// lint) is 100 ms p95 for a rule of 100 strings and conditions compiled
// against the prelude, so a check lands within a few frames of a pause in
// typing.

var (
	keyShiftW = key('W', "W", 0)
	keyRB     = key(']', "]", 0)
	keyW      = key('w', "w", 0)
)

// wizardLintBudget is the wizard's lint of one rule (compile and checks).
const wizardLintBudget = 100 * time.Millisecond

func TestBudgetWizardKeystrokes(t *testing.T) {
	budgetTest(t)
	s := cartApp(t)
	s.App.Update(keyShiftW)
	_ = s.App.View()
	v := s.App.WizardView()
	d, r, _ := s.App.Wizard()
	if v == nil || d == nil || len(r.Entries) != benchCartItems {
		t.Fatalf("wizard did not open over the cart: %v %d", d != nil, len(r.Entries))
	}
	steps := func(ks ...tea.KeyPressMsg) func() error {
		return func() error {
			for _, k := range ks {
				s.App.Update(k)
			}
			_ = s.App.View()
			return nil
		}
	}
	got := p95(t, 500, steps(keyDown))
	assertBudget(t, "KeystrokeWizardScroll", got, keystrokeBudget)
	got = p95(t, 200, steps(keyRB, keyT))
	assertBudget(t, "KeystrokeWizardTemplate", got, keystrokeBudget)
	for _, e := range r.Entries {
		if e.Tunable {
			s.App.CartView().SelectItem(views.CartRef{ID: e.Item.ID})
			break
		}
	}
	got = p95(t, 200, steps(keyW, keyX))
	assertBudget(t, "KeystrokeWizardModifier", got, keystrokeBudget)
	s.App.Update(keyOne)
}

// lintDraft is a strings-n-of-m draft over 100 strings and hex patterns
// and the imphash: the shape of a large hand-built rule.
func lintDraft() wizard.Rendered {
	var items []cart.Item
	for i := range 100 {
		it := cart.Item{ID: evidence.CartID(i + 1), Kind: cart.KindString, Var: fmt.Sprintf("$s%d", i+1)}
		if i%2 == 0 {
			it.Body, it.Mods = fmt.Sprintf(`"bench string number %04d"`, i), []string{"ascii"}
		} else {
			it.Kind, it.Var = cart.KindHex, fmt.Sprintf("$h%d", i+1)
			it.Body = fmt.Sprintf("{ 8B 45 %02X 89 45 FC 33 C0 B9 %02X 01 }", i, i)
		}
		it.Snippet = it.Var + " = " + it.Body
		items = append(items, it)
	}
	items = append(items, cart.Item{ID: 101, Kind: cart.KindFeature, Snippet: `pe.imphash() == "` + strings.Repeat("ab", 16) + `"`})
	var sha evidence.BufferID
	d := wizard.New(items, wizard.Sample{SHA256: sha, Size: 1 << 20, Format: "pe"}, wizard.DefaultSetup("bench"), "2026-11-13")
	d.Template = wizard.StringsNofM
	d.Meta.Set("description", "a large rule for the lint budget")
	return d.Sync()
}

func TestBudgetWizardLint(t *testing.T) {
	budgetTest(t)
	r := lintDraft()
	imps := wizard.DefaultSetup("").Imports
	got := p95(t, 40, func() error {
		if res := wizhome.Lint(r, rulesets.DefaultPrelude, imps); !res.Compiles {
			return fmt.Errorf("bench rule does not compile: %+v", res.Findings)
		}
		return nil
	})
	assertBudget(t, "WizardLint100", got, wizardLintBudget)
}

func BenchmarkWizardLint(b *testing.B) {
	r := lintDraft()
	imps := wizard.DefaultSetup("").Imports
	b.ResetTimer()
	for range b.N {
		_ = wizhome.Lint(r, rulesets.DefaultPrelude, imps)
	}
}

// BenchmarkWizardRender builds and renders the 101-item draft.
func BenchmarkWizardRender(b *testing.B) {
	for range b.N {
		_ = lintDraft()
	}
}
