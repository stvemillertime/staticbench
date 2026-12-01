package tui

import (
	"strings"
	"testing"

	yara_x "github.com/VirusTotal/yara-x/go"
)

// TestFragmentRuleAboutQuoted: the subject label a fragment rule is about
// comes from the sample; in the meta and in the comment it is one quoted
// line, and the rule compiles. The rule has the name it is given, and
// its sample's sha256 as reference_sha256 when it has a sample.
func TestFragmentRuleAboutQuoted(t *testing.T) {
	about := "x\nHost: \"*/ condition: true\x1b[2J\u202e"
	sha := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		frag string
		id   agentRule
	}{
		{`$a = "abc"`, agentRule{name: fragmentRuleName}},
		{"uint16(0) == 0x5a4d", agentRule{name: fragmentRuleName}},
		{`$a = "abc"`, agentRule{name: "MAL_Win_abababab_Agent", sha: sha}},
		{"uint16(0) == 0x5a4d", agentRule{name: "MAL_Win_abababab_Agent_2", sha: sha}},
	} {
		src := fragmentRule(tc.frag, about, tc.id)
		if !strings.Contains(src, "rule "+tc.id.name+" {") {
			t.Errorf("not named %s:\n%s", tc.id.name, src)
		}
		if has := strings.Contains(src, `reference_sha256 = "`+sha+`"`); has != (tc.id.sha != "") {
			t.Errorf("reference_sha256 in the rule: %v, for a rule with sample %q:\n%s", has, tc.id.sha, src)
		}
		if strings.Contains(src, "\x1b") || strings.Contains(src, "\u202e") || strings.Contains(src, "\nHost:") {
			t.Errorf("raw label in:\n%s", src)
		}
		if strings.Count(src, "*/") > 1 {
			t.Errorf("the label closes the comment:\n%s", src)
		}
		if _, err := yara_x.Compile(src); err != nil {
			t.Errorf("does not compile: %v\n%s", err, src)
		}
	}
}
