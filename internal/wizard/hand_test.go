package wizard

import (
	"strings"
	"testing"

	"staticbench/internal/evidence"
)

func TestHand(t *testing.T) {
	d := draft(t)
	gen := d.Sync().Text
	text := `rule MAL_Win_UsbP_Code
{
    meta:
        author = "me"
        description = "hand written"
        family = "UsbP"
    strings:
        $c = { 55 8B EC ?? ?? 6A FF }
    condition:
        is_pe and $c
}`
	if err := d.SetHand(text); err != nil {
		t.Fatal(err)
	}
	r := d.Sync()
	if r.Name != "MAL_Win_UsbP_Code" || d.Name != r.Name || !d.NameSet {
		t.Fatalf("hand render %q name %q", r.Text, r.Name)
	}
	// The wizard's own fields left out of the text are put back in meta.
	for _, want := range []string{"        family = \"UsbP\"\n        date = \"", "        version = 1\n", "        status = \"draft\"\n", "        score = 50\n    strings:\n        $c = { 55 8B EC ?? ?? 6A FF }"} {
		if !strings.Contains(r.Text, want) {
			t.Errorf("no %q in\n%s", want, r.Text)
		}
	}
	if strings.Contains(r.Text, "cart_flags") {
		t.Errorf("stale cart_flags put back:\n%s", r.Text)
	}
	text = r.Text
	if d.Meta.Get("family") != "UsbP" || d.Meta.Get("description") != "hand written" || d.Meta.Get("cart_flags") != "" {
		t.Errorf("meta %v", d.Meta.Values)
	}
	if r.Cond != "is_pe and $c" || len(r.Lines) != strings.Count(r.Text, "\n") {
		t.Errorf("cond %q lines %d", r.Cond, len(r.Lines))
	}
	if r.Lines[3].Section != "meta" || r.Lines[11].Section != "strings" || r.Lines[14].Section != "condition" {
		t.Errorf("sections %+v", r.Lines)
	}
	for _, e := range r.Entries {
		if e.Used() || e.Why != HandWhy {
			t.Errorf("entry %+v in a hand rule", e)
		}
	}
	if r.CartFlags() != "" {
		t.Errorf("cart flags %q", r.CartFlags())
	}
	// The cart changing leaves the hand text alone.
	d.SetItems(d.Items[:1])
	if d.Sync().Text != text {
		t.Error("cart change rewrote the hand text")
	}
	d.ClearHand()
	if d.Sync().Text == text || d.Sync().Name != "MAL_Win_UsbP_Code" {
		t.Error("ClearHand kept the hand text or lost the name")
	}
	_ = gen

	for _, bad := range []string{"", "rule a { condition: true } rule b { condition: true }", "rule 1x { condition: true }", "rule a { condition: \"unterminated"} {
		if err := d.SetHand(bad); err == nil {
			t.Errorf("SetHand(%q) took it", bad)
		}
	}
}

func TestSetSlotAndOnly(t *testing.T) {
	d := draft(t)
	if err := d.SetSlot(1, SlotOff); err != nil {
		t.Fatal(err)
	}
	slot := func(f evidence.CartID) Slot {
		for _, e := range d.Render().Entries {
			if e.Item.ID == f {
				return e.Slot
			}
		}
		t.Fatalf("no %v", f)
		return 0
	}
	if slot(1) != SlotOff {
		t.Errorf("F1 %s", slot(1))
	}
	if err := d.SetSlot(1, SlotCondition); err == nil {
		t.Error("a string took the condition clause")
	}
	if err := d.SetSlot(99, SlotOff); err == nil {
		t.Error("an unknown item took a slot")
	}
	// Only F1: it comes back, every other used item goes off.
	n, err := d.Only(1)
	if err != nil || n == 0 {
		t.Fatalf("Only: %d %v", n, err)
	}
	for _, e := range d.Render().Entries {
		if (e.Item.ID == 1) != e.Used() {
			t.Errorf("after Only(1): %v %s", e.Item.ID, e.Slot)
		}
	}
	if _, err := d.Only(6); err == nil {
		t.Error("Only on a rule copy (never usable) succeeded")
	}
}

func TestInsertMeta(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"rule a {\n    condition:\n        true\n}", "rule a {\n    meta:\n        x = 1\n    condition:\n        true\n}"},
		{"rule a\n{\n    meta:\n        y = 2\n\n    strings:\n        $s = \"a\"\n    condition:\n        $s\n}", "rule a\n{\n    meta:\n        y = 2\n        x = 1\n\n    strings:\n        $s = \"a\"\n    condition:\n        $s\n}"},
	} {
		if got := insertMeta(c.in, []string{"        x = 1"}); got != c.want {
			t.Errorf("insertMeta:\n%s\nwant\n%s", got, c.want)
		}
	}
}

// TestWithText: a name or a metadata value typed over a rule built from
// the cart leaves it built from the cart (the items still shape it, the
// meta lines in any order); any other change makes the text the rule, and
// text that is not one rule is kept with the reason.
func TestWithText(t *testing.T) {
	base := draft(t)
	gen := base.Sync().Text
	if base.Hand != "" {
		t.Fatal("the test draft is not generated")
	}

	// Unchanged text is the same draft.
	if d := base.WithText(gen); d.Hand != "" || d.Sync().Text != gen {
		t.Fatalf("unchanged text: hand %v", d.Hand != "")
	}

	// A new name, a changed value and a new optional field, the new line
	// put where the generated rule would not put it.
	ls := strings.Split(gen, "\n")
	ls[0] = "rule MAL_Typed_Name"
	typed := strings.Join(ls, "\n")
	typed = strings.Replace(typed, "    meta:\n", "    meta:\n        description = \"typed in the rule\"\n", 1)
	typed = strings.Replace(typed, "score = 50", "score = 60", 1)
	d := base.WithText(typed)
	if d.Hand != "" {
		t.Fatalf("typed metadata made the rule hand-written:\n%s", typed)
	}
	if d.Name != "MAL_Typed_Name" || !d.NameSet || d.Meta.Get("score") != "60" || d.Meta.Get("description") != "typed in the rule" {
		t.Fatalf("name %q, meta %v", d.Name, d.Meta.Values)
	}
	if len(d.Items) != len(base.Items) || !strings.Contains(d.Sync().Text, `description = "typed in the rule"`) {
		t.Errorf("the cart no longer shapes it:\n%s", d.Sync().Text)
	}
	if base.Name == "MAL_Typed_Name" || base.Meta.Get("score") == "60" {
		t.Error("WithText changed its base")
	}

	// A field the schema does not have, or a changed condition: by hand.
	for name, text := range map[string]string{
		"unknown field": strings.Replace(gen, "    meta:\n", "    meta:\n        made_up = \"x\"\n", 1),
		"condition":     strings.Replace(gen, "    condition:\n", "    condition:\n        filesize > 1 and\n", 1),
	} {
		if d := base.WithText(text); d.Hand != text || d.HandErr != "" {
			t.Errorf("%s: hand %v, err %q", name, d.Hand != "", d.HandErr)
		}
	}

	// Half-typed text is kept, with why it does not read; the name stays.
	half := strings.Replace(gen, "    condition:", "    condition: (", 1) + "\nrule second { condition: true }\n"
	d = base.WithText(half)
	if d.Hand != half || d.HandErr == "" || d.Name != base.Name {
		t.Errorf("half-typed: err %q name %q", d.HandErr, d.Name)
	}
	if ps := d.Problems(); len(ps) != 1 || ps[0].Field != "rule" {
		t.Errorf("problems %+v", ps)
	}
}
