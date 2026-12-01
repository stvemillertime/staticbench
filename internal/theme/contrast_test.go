package theme

import (
	"math"
	"strconv"
	"testing"
)

// luminance is a "#rrggbb" colour's relative luminance (WCAG 2).
func luminance(hex string) float64 {
	ch := func(i int) float64 {
		n, _ := strconv.ParseUint(hex[i:i+2], 16, 8)
		c := float64(n) / 255
		if c <= 0.03928 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(1) + 0.7152*ch(3) + 0.0722*ch(5)
}

// contrast is the WCAG contrast ratio of two colours, 1 to 21.
func contrast(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func TestContrastMath(t *testing.T) {
	if c := contrast("#000000", "#ffffff"); math.Abs(c-21) > 0.01 {
		t.Errorf("black on white: %.2f", c)
	}
}

// The floors every built-in keeps, so a theme cannot be added that the
// analyst has to squint at: plain text on every part of the screen, the
// dim text, and each colour a role writes text in.
const (
	textFloor   = 4.5
	dimFloor    = 2.5
	accentFloor = 3.0
)

func TestBuiltinsContrast(t *testing.T) {
	for _, n := range Names() {
		th, _ := Builtin(n)
		if th.Mono {
			continue
		}
		s := th.Surfaces
		for name, bg := range map[string]string{"base": th.Base.BG, "bar": s.Bar, "bar-low": s.BarLow, "side": s.Side, "info": s.Info} {
			if c := contrast(th.Base.FG, bg); c < textFloor {
				t.Errorf("%s: text on %s is %.2f:1, under %.1f", n, name, c, textFloor)
			}
			if c := contrast(th.Base.Dim, bg); c < dimFloor {
				t.Errorf("%s: dim text on %s is %.2f:1, under %.1f", n, name, c, dimFloor)
			}
		}
		if c := contrast(th.Base.FG, th.Evidence.Selection); c < textFloor {
			t.Errorf("%s: text on the selection is %.2f:1, under %.1f", n, c, textFloor)
		}
		if c := contrast(th.Base.FG, s.Button); c < textFloor {
			t.Errorf("%s: text on a button is %.2f:1, under %.1f", n, c, textFloor)
		}
		// The colours text is written in, on the two places lists are drawn.
		accents := map[string]string{
			"focus": th.Base.Focus, "link": th.Base.Link, "rare": th.Prevalence.Rare, "uncommon": th.Prevalence.Uncommon, "unique": th.Prevalence.Unique,
			"mal": th.Counts.Mal, "good": th.Counts.Good,
			"yara": th.Evidence.Yara, "capa": th.Evidence.Capa, "feature": th.Evidence.Feature, "string": th.Evidence.String, "flag": th.Evidence.Flag,
			"keyword": th.Syntax.Keyword, "literal": th.Syntax.Literal, "number": th.Syntax.Number, "variable": th.Syntax.Variable,
			"error": th.Lint.Error, "warning": th.Lint.Warning, "pass": th.Lint.Pass,
			"code": th.Regions.Code, "packed": th.Regions.Packed, "payload": th.Regions.Payload,
		}
		for name, fg := range accents {
			for where, bg := range map[string]string{"base": th.Base.BG, "side": s.Side} {
				if c := contrast(fg, bg); c < accentFloor {
					t.Errorf("%s: %s (%s) on %s is %.2f:1, under %.1f", n, name, fg, where, c, accentFloor)
				}
			}
		}
	}
}
