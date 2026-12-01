package cart

import (
	"strings"
	"testing"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// TestClauseChipKeepsItsBlock: the clause chip is a filled block on the
// cursor's row too, not "[N of]" in the cursor's colours.
func TestClauseChipKeepsItsBlock(t *testing.T) {
	st := State{Ver: 1, RuleVer: 1,
		Items: []cart.Item{
			{ID: 1, Kind: cart.KindString, Var: "$s1", Short: "$s1 krnl32", Snippet: `$s1 = "krnl32.dll"`, Body: `"krnl32.dll"`},
			{ID: 2, Kind: cart.KindString, Var: "$s2", Short: "$s2 gate", Snippet: `$s2 = "gate.php"`, Body: `"gate.php"`},
		},
		Rule: map[evidence.CartID]Use{1: {In: true, Clause: "N of"}, 2: {Clause: "off"}}}
	v := New(func() State { return st })
	tk := theme.Resolve(theme.Mocha())
	chip, _ := tk.SGR(theme.Chip)
	for _, focused := range []bool{true, false} {
		out := v.Render(views.Context{W: 60, H: 10, Focused: focused, Tokens: tk})
		if it, ok := v.CursorCartItem(); !ok || it.ID != 1 {
			t.Fatalf("the cursor is not on the first item: %+v %v", it, ok)
		}
		if strings.Contains(out, "[N of]") || strings.Contains(out, "[off ]") {
			t.Errorf("focused %v: a chip is drawn with its brackets:\n%q", focused, out)
		}
		for _, want := range []string{chip + " N of ", chip + " off  "} {
			if !strings.Contains(out, want) {
				t.Errorf("focused %v: no chip %q:\n%q", focused, want, out)
			}
		}
	}
	// A theme with no colour has the brackets, on the cursor's row too.
	mono, _ := theme.Builtin("mono")
	if out := v.Render(views.Context{W: 60, H: 10, Focused: true, Tokens: theme.Resolve(mono)}); !strings.Contains(out, "[N of]") {
		t.Errorf("mono: no [N of]:\n%q", out)
	}
}
