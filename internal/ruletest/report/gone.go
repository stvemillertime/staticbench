package report

import "regexp"

// A <rule>.test.toml written when samples had families may hold a "families"
// list and goals on precision, recall or families: metrics of malware
// family labels, which no longer exist. Parse reads them and drops them,
// so the file loads as it did; nothing writes them.
type oldSpec struct {
	Spec
	Gone []string `toml:"families"`
}

var reGoneGoal = regexp.MustCompile(`^\s*(precision|recall|families)\b`)

// dropGone is goals without the ones on a gone metric.
func dropGone(goals []string) []string {
	var out []string
	for _, g := range goals {
		if !reGoneGoal.MatchString(g) {
			out = append(out, g)
		}
	}
	return out
}
