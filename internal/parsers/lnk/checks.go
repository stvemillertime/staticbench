package lnk

import (
	"strings"
	"unicode/utf8"

	"staticbench/internal/format"
)

// checks records what a shortcut built to deceive has: arguments padded
// out of the Properties dialog's view, a document's icon on a shell, an
// environment target that is not the link's, a payload after the
// terminal block.
func (p *parser) checks() {
	a := p.args
	if a.set {
		if pad, what := padding(a.text); pad > 0 && (pad >= 16 || hasControl(a.text[:padBytes(a.text, pad)])) {
			p.f.Anomaly("padded-arguments", a.at, "%d leading padding characters (%s) push the command out of the Properties dialog's view", pad, what)
		}
		if n := utf8.RuneCountInString(a.text); n > maxStringCount {
			p.f.Anomaly("long-arguments", a.at, "the arguments are %d characters: the Properties dialog shows the first %d", n, maxStringCount)
		}
	}
	link := p.infoPath
	if link == "" {
		link = p.idPath
	}
	if p.infoPath != "" && p.idPath != "" && base(p.infoPath) != base(p.idPath) {
		p.f.Anomaly("target-paths-differ", -1, "the LinkInfo names %s and the target ID list %s", p.infoPath, p.idPath)
	}
	switch {
	case p.envTarget != "" && link != "" && base(p.envTarget) != base(link):
		p.f.Anomaly("environment-target-differs", -1, "the environment block names %s, the link %s (PreferEnvironmentPath picks which runs)", p.envTarget, link)
	case p.envTarget != "" && link == "":
		p.f.Anomaly("environment-target-only", -1, "the only target is the environment block's %s: no ID list or LinkInfo names one", p.envTarget)
	}
	icon := p.icon
	if icon == "" {
		icon = p.iconEnv
	}
	if icon != "" && documentExts[ext(icon)] {
		for _, t := range []string{link, p.envTarget, p.relPath} {
			if t != "" && shells[base(t)] {
				p.f.Anomaly("decoy-icon", -1, "the icon is %s, a document's, and the target is %s", icon, t)
				break
			}
		}
	}
	if n := p.overlayN; n > 0 {
		what := ""
		if fi := format.Sniff(p.d[p.overlayAt:]); fi.Format != format.Unknown {
			what = ", starting as " + fi.Format
		}
		switch {
		case n >= hugeOverlay:
			p.f.Anomaly("huge-overlay", p.overlayAt, "%s appended to the shortcut%s: a shortcut needs none", sizeText(n), what)
		case n >= 1024 || what != "":
			p.f.Anomaly("overlay-data", p.overlayAt, "%s appended to the shortcut%s", sizeText(n), what)
		}
	}
}

// padBytes is the byte length of s's first n runes.
func padBytes(s string, n int) int {
	i := 0
	for k := range s {
		if i == n {
			return k
		}
		i++
	}
	return len(s)
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r != ' ' && r != '\t' }) >= 0
}
