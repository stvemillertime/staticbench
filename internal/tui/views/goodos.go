package views

import (
	"strings"

	"staticbench/internal/evidence"
	"staticbench/internal/termsafe"
)

// Goodware by folder: the words the hover, the
// Inspector, the rule test and `staticbench prevalence` share. The
// folders are the ones right under the goodware corpus's root, whatever
// they stand for (an OS each, in the layout it was made for).

// OSSplits reports whether the goodware is in more than one folder, by
// the folders' totals: with one folder, or none, a split says nothing
// and is not shown.
func OSSplits(totals []evidence.OSCount) bool { return len(totals) > 1 }

// TopFolder is how the goodware corpus root itself is named, for a file
// that sits in no folder under it.
const TopFolder = "(top)"

// OSLabel is a goodware folder's name as drawn. The name is the
// corpus's own folder's, so its hidden characters are written as escapes:
// it is plain text, which the hover box and the CLI draw as
// it is.
func OSLabel(os string) string {
	if os == "" {
		return TopFolder
	}
	return termsafe.Line(os)
}

// OSTotal is folder os's goodware total in totals, 0 when not known.
func OSTotal(totals []evidence.OSCount, os string) int {
	for _, t := range totals {
		if t.OS == os {
			return t.Files
		}
	}
	return 0
}

// OSPart is one folder's count: "w11-vm 3,785", or "w11-vm 3,785/147,188"
// when its total is known.
func OSPart(c evidence.OSCount, totals []evidence.OSCount) string {
	s := OSLabel(c.OS) + " " + Commas(c.Files)
	if t := OSTotal(totals, c.OS); t > 0 {
		s += "/" + Commas(t)
	}
	return s
}

// OSLine is every folder of split on one line, most files first: "w11-vm
// 3,785/147,188 · windows 3,806/46,557". "" when split is empty.
func OSLine(split, totals []evidence.OSCount) string {
	parts := make([]string, len(split))
	for i, c := range split {
		parts[i] = OSPart(c, totals)
	}
	return strings.Join(parts, " · ")
}

// OSNone is the folders of totals that split has no file in, in totals'
// order.
func OSNone(split, totals []evidence.OSCount) []string {
	var out []string
	for _, t := range totals {
		found := false
		for _, c := range split {
			if c.OS == t.OS {
				found = true
				break
			}
		}
		if !found {
			out = append(out, OSLabel(t.OS))
		}
	}
	return out
}
