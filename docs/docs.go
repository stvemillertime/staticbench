// Package docs embeds the documents the program hands on: the plugin
// contract, which the agent's plugin help is given.
package docs

import (
	_ "embed"
	"strings"
)

// Plugins is docs/PLUGINS.md.
//
//go:embed PLUGINS.md
var Plugins string

// Section is the part of a Markdown text under the heading line that
// starts with heading ("## The wire", "### An engine"), up to the next
// heading of the same level or higher; "" when there is none.
func Section(md, heading string) string {
	lines := strings.Split(md, "\n")
	level := strings.IndexFunc(heading, func(r rune) bool { return r != '#' })
	if level <= 0 {
		return ""
	}
	start := -1
	fenced := false
	for i, l := range lines {
		if strings.HasPrefix(l, "```") {
			fenced = !fenced
		}
		if fenced {
			continue
		}
		if start < 0 {
			if strings.HasPrefix(l, heading) {
				start = i
			}
			continue
		}
		if n := strings.IndexFunc(l, func(r rune) bool { return r != '#' }); n > 0 && n <= level && strings.HasPrefix(l[n:], " ") {
			return strings.TrimRight(strings.Join(lines[start:i], "\n"), "\n")
		}
	}
	if start < 0 {
		return ""
	}
	return strings.TrimRight(strings.Join(lines[start:], "\n"), "\n")
}
