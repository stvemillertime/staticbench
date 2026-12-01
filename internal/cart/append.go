package cart

import (
	"fmt"
	"regexp"
	"strings"
)

// Appended is what AppendTo did with the items.
type Appended struct {
	// Strings and Conds are the items added as strings and as conditions;
	// Names the variables the strings got.
	Strings, Conds int
	Names          []string
	// Had are the items the rule holds already (the same pattern, the
	// same condition); Skipped the ones that are no YARA-X to add (an
	// item still hashing, one with a problem).
	Had, Skipped int
	// Widened: the condition did not cover the new strings, so it now
	// ends "or any of ($cart_*)".
	Widened bool
}

// Added is how many items went in.
func (a Appended) Added() int { return a.Strings + a.Conds }

var (
	reAppStrings   = regexp.MustCompile(`(?m)^[ \t]*strings[ \t]*:[ \t]*$`)
	reAppCondition = regexp.MustCompile(`\bcondition[ \t]*:`)
	reAppIdent     = regexp.MustCompile(`\$[A-Za-z0-9_]+`)
)

// AppendTo puts cart items in a rule that is already written (feat/
// cart-any-rule: the analyst adds items to whatever rule is shown, not
// only to the one the cart generates). A string or hex item goes at the
// end of the strings section as $cart_N, with its modifiers, and a
// condition that does not cover it ("them", "$cart_*") is widened with
// "or any of ($cart_*)", as mutate.AppendStrings does for $mut_*. A
// condition item (a feature test, a hash of bytes) is ANDed on. The
// text is the rule's as typed: nothing else of it is changed. It is an
// error when no item can be added.
func AppendTo(text string, items []Item) (string, Appended, error) {
	var res Appended
	cis := reAppCondition.FindAllStringIndex(text, -1)
	end := strings.LastIndexByte(text, '}')
	if len(cis) == 0 || end < cis[len(cis)-1][1] {
		return "", res, fmt.Errorf("the rule has no condition: section")
	}
	ci := cis[len(cis)-1]
	taken := map[string]bool{}
	for _, id := range reAppIdent.FindAllString(text, -1) {
		taken[id] = true
	}
	cond := strings.TrimSpace(text[ci[1]:end])
	var lines, conds []string
	n := 0
	for _, it := range items {
		switch it.Section() {
		case SecStrings:
			body := it.Body
			if body == "" {
				if _, after, ok := strings.Cut(it.Snippet, " = "); ok {
					body = after
				}
			}
			if body == "" {
				res.Skipped++
				continue
			}
			def := body
			if it.Body != "" && len(it.Mods) > 0 {
				def += " " + strings.Join(it.Mods, " ")
			}
			if strings.Contains(text, "= "+def) {
				res.Had++
				continue
			}
			var name string
			for {
				n++
				if name = fmt.Sprintf("$cart_%d", n); !taken[name] {
					break
				}
			}
			taken[name] = true
			res.Names = append(res.Names, name)
			lines = append(lines, fmt.Sprintf("        %s = %s  // %v", name, def, it.ID))
			res.Strings++
		case SecCondition:
			expr := strings.TrimSpace(it.Snippet)
			if strings.Contains(cond, expr) {
				res.Had++
				continue
			}
			conds = append(conds, expr)
			res.Conds++
		default:
			res.Skipped++
		}
	}
	if res.Added() == 0 {
		switch {
		case res.Had > 0 && res.Skipped == 0:
			return "", res, fmt.Errorf("the rule has %s already", these(res.Had))
		case res.Had > 0:
			return "", res, fmt.Errorf("the rule has %s already, and %d cannot be added (not YARA-X yet)", these(res.Had), res.Skipped)
		}
		return "", res, fmt.Errorf("nothing to add: an item that is not YARA-X yet is not put in a rule")
	}
	if cond == "" {
		cond = "true"
	}
	if len(lines) > 0 && !strings.Contains(cond, "them") && !strings.Contains(cond, "$cart_*") {
		cond = "(" + cond + ") or any of ($cart_*)"
		res.Widened = true
	}
	for _, c := range conds {
		cond = "(" + cond + ")\n        and " + c
	}
	var b strings.Builder
	if len(lines) > 0 {
		if reAppStrings.FindStringIndex(text[:ci[0]]) == nil {
			b.WriteString("    strings:\n")
		}
		b.WriteString(strings.Join(lines, "\n") + "\n")
	}
	// The strings section ends where condition: starts: on its own line
	// as a rule is laid out, or after whatever precedes it on that line.
	at := strings.LastIndexByte(text[:ci[0]], '\n') + 1
	head, indent := text[:at], text[at:ci[0]]
	if strings.TrimSpace(indent) != "" {
		head, indent = text[:ci[0]]+"\n", "    "
	}
	return head + b.String() + indent + text[ci[0]:ci[1]] + "\n        " + cond + "\n" + text[end:], res, nil
}

func these(n int) string {
	if n == 1 {
		return "it"
	}
	return fmt.Sprintf("these %d", n)
}
