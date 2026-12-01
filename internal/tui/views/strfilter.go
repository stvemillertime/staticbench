package views

import (
	"slices"

	"staticbench/internal/session"
)

// Hide is which of a sample's strings are listed, by what goodware has:
// one choice of three, each stricter than the one before. It is the one
// filter of the Evidence panel's STRINGS section and of the Strings
// view: the same value, read by both, so the
// section is the view's first rows. Its chip says it in the words every
// section's chip uses: "all" is the
// broadest choice everywhere, and "no goodware" means in no goodware
// file here as it does on YARA-X, CAPA and FEATURES (good == 0).
type Hide uint8

const (
	// ShowAll lists every string, the common ones dimmed. It is the zero
	// value and the default: nothing is left out until the analyst asks.
	ShowAll Hide = iota
	// Uncommon ("uncommon": not common in goodware) leaves out what is
	// common in goodware (Chaff: the chaff filter's strings and the ones
	// FLOSS tags as noise).
	Uncommon
	// NoGoodware leaves out, with those, every string some goodware
	// file has. A string with no verdict (yet, or no chaff build) is
	// left out too: nothing says goodware does not have it.
	// A string a deobfuscation built stays (Keep).
	NoGoodware
)

// Hides are the choices in the order a click or the key steps them:
// broad to narrow, as on every section's chip.
func Hides() []Hide { return []Hide{ShowAll, Uncommon, NoGoodware} }

// ID is h's name for a command's argument: its chip's words, joined by
// "-" as the built-in profiles' IDs are ("all", "no-goodware").
func (h Hide) ID() string {
	return [...]string{ShowAll: "all", Uncommon: "uncommon", NoGoodware: "no-goodware"}[h]
}

// Label is what the chip says for h.
func (h Hide) Label() string {
	return [...]string{ShowAll: "all", Uncommon: "uncommon", NoGoodware: "no goodware"}[h]
}

// HideByID is the choice named id.
func HideByID(id string) (Hide, bool) {
	for _, h := range Hides() {
		if h.ID() == id {
			return h, true
		}
	}
	return ShowAll, false
}

// Step is the choice step steps from h land on (1 the next, -1 the one
// before, wrapping). NoGoodware is stepped over when no chaff build is
// loaded: it would hide every string.
func (h Hide) Step(step int, chaffBuilt bool) Hide {
	if step == 0 {
		step = 1
	}
	dir := 1
	if step < 0 {
		dir, step = -1, -step
	}
	all := Hides()
	i := slices.Index(all, h)
	for ; step > 0; step-- {
		for {
			i = ((i+dir)%len(all) + len(all)) % len(all)
			if all[i] != NoGoodware || chaffBuilt {
				break
			}
		}
	}
	return all[i]
}

// Next is Step(1, chaffBuilt).
func (h Hide) Next(chaffBuilt bool) Hide { return h.Step(1, chaffBuilt) }

// StringFilters are the strings' own filter. A
// profile, its chips and :filter are for rules, capabilities and
// features, which have corpus counts: a string has none, so "0 good" or
// "rare" hid every string. This reads the chaff verdict the string
// already has. The zero value is the default: every string listed.
type StringFilters struct {
	Hide Hide
}

// Keep reports whether e is listed. taggers are the engines that tagged
// a string of the sample (LearnTaggers).
//
// A string a deobfuscation built (stack, tight, decoded) is always
// listed, whatever the choice and whatever goodware has: that the sample
// hid it is what makes it worth reading. Only the Strings view's kinds
// chip takes it off the list.
func (f StringFilters) Keep(e *session.Entry, taggers []string) bool {
	if e.Found().Built() {
		return true
	}
	if f.Hide != ShowAll && Chaff(e, taggers) {
		return false
	}
	if f.Hide == NoGoodware && (e.Chaff == nil || e.Chaff.InGoodware()) {
		return false
	}
	return true
}

// StringsLens names the strings' filter chip for the shell. It is no
// profile.Lens (strings have no corpus counts): its choices are Hides,
// stepped by the same command, keys and click as a profile chip.
const StringsLens = "evidence.strings"

// StringsFilterTip explains the strings' filter chip, wherever it is
// drawn (views.Tipper).
const StringsFilterTip = "The one filter of the sample's strings, in the words every section's chip uses: all (the default: every string, the ones common in clean software dimmed), uncommon (what many clean files have is left out) and no goodware (only what no clean file has). A string the program builds or decodes when it runs (stack) is listed under all three. It is one setting: the Evidence panel's STRINGS section and the Strings view list by it together. Strings have no corpus counts, so rare is not offered; the chaff filter says what goodware has. Click it, or ] P, to step to the next; [ P steps back."
