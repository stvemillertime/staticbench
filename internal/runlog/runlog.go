// Package runlog is the record of what processed a sample: one Step for
// every processor and subsystem of an open, written whatever happened.
// A step that ran and found nothing, one that does not
// apply to the file, one that was cut short and one that failed are four
// different records, where before they were all the same silence.
//
// It is a leaf: value types only, so a view may import it (ADR 0003).
// internal/triage builds the steps (triage.Steps); an engine adapter adds
// the steps only it knows (FLOSS's command line and its subsystems)
// through engine.Batch, and the result cache keeps them with the result.
package runlog

import (
	"strings"
	"time"
)

// State is how a step ended.
type State uint8

const (
	// Running: not ended yet.
	Running State = iota
	// OK: ran to its end with nothing cut. Finding nothing is OK.
	OK
	// Partial: ran but not over everything (a cap, a timeout, a
	// subsystem skipped, static strings only), or could have run and
	// did not (not installed, switched off, cancelled).
	Partial
	// Failed: an error, a crash, output that would not parse.
	Failed
	// NA: cannot apply to this file (its format, its processor, its
	// size). Why says which.
	NA
)

var stateNames = [...]string{Running: "running", OK: "ok", Partial: "partial", Failed: "failed", NA: "n/a"}

func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return "?"
}

// Glyph is the state's mark, which says it without a colour: ✓ ok,
// ! partial, ✗ failed, – not applicable, … running.
func (s State) Glyph() string {
	return [...]string{Running: "…", OK: "✓", Partial: "!", Failed: "✗", NA: "–"}[min(s, NA)]
}

// MarshalText writes the state as its name.
func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText reads a state's name; an unknown one is Partial, so a
// newer build's word is never read as a success.
func (s *State) UnmarshalText(b []byte) error {
	for i, n := range stateNames {
		if n == string(b) {
			*s = State(i)
			return nil
		}
	}
	*s = Partial
	return nil
}

// The groups of the ledger, in the order they are listed.
const (
	GroupFile      = "file"
	GroupStructure = "structure"
	GroupYARA      = "yara-x"
	GroupStrings   = "strings"
	GroupCode      = "code"
	GroupCorpus    = "corpus"
	GroupCapa      = "capa"
	GroupPlugins   = "plugins"
	// GroupStartup is the app's own: what it could not set up as it
	// started (a settings file that does not read, a plugin that does
	// not load). It is the same for every sample of a session.
	GroupStartup = "startup"
)

// Groups are the groups in order.
func Groups() []string {
	return []string{GroupFile, GroupStructure, GroupYARA, GroupStrings, GroupCode, GroupCorpus, GroupCapa, GroupPlugins, GroupStartup}
}

// Step is one processor's (or one subsystem's) record for one sample.
type Step struct {
	// ID names the step for good: "strings.floss.stack". Parent is the
	// ID of the step it is a part of, "" for a step of a group.
	ID     string `json:"id"`
	Parent string `json:"parent,omitempty"`
	Group  string `json:"group"`
	Label  string `json:"label"`
	State  State  `json:"state"`
	// Count is what the step produced (strings, features, functions);
	// Counted says the step counts something, so 0 is "found none" and
	// not "has no number".
	Count   int  `json:"count"`
	Counted bool `json:"counted,omitempty"`
	// Unit is what Count counts, plural: "strings".
	Unit string `json:"unit,omitempty"`
	// Why is the gap, the cap, the reason it did not run or the error:
	// one sentence. A step that is OK may still say something here
	// ("ascii 1,204 · wide 88").
	Why     string        `json:"why,omitempty"`
	Impl    string        `json:"impl,omitempty"`
	Version string        `json:"version,omitempty"`
	Elapsed time.Duration `json:"elapsed_ns,omitempty"`
	Cached  bool          `json:"cached,omitempty"`
	// Cmd is the exact command line of a step that ran a program, with
	// the sample's path as "<sample>"; Env what was set in or taken out
	// of its environment; Exit its exit status ("" when it did not end).
	Cmd  []string `json:"cmd,omitempty"`
	Env  []string `json:"env,omitempty"`
	Exit string   `json:"exit,omitempty"`
	// Link says what the step's count lists, for a jump to it: a kind
	// and a source of the Strings view, a prefix of the features.
	Link *Link `json:"link,omitempty"`
}

// Link is where a count's items are listed.
type Link struct {
	// View is "strings", "features" or "rules".
	View string `json:"view"`
	// Kind and Source select strings (session.StrKinds; a source's name,
	// or session.SourceMany / SourceOne); Prefix selects features.
	Kind   string `json:"kind,omitempty"`
	Source string `json:"source,omitempty"`
	Prefix string `json:"prefix,omitempty"`
}

// CmdLine is the command line as one line a shell would take.
func (s Step) CmdLine() string {
	parts := make([]string, len(s.Cmd))
	for i, a := range s.Cmd {
		parts[i] = quote(a)
	}
	return strings.Join(parts, " ")
}

func quote(a string) string {
	if a == "" {
		return "''"
	}
	if strings.IndexFunc(a, func(r rune) bool {
		return r <= ' ' || strings.ContainsRune(`'"\$&|;()<>*?[]{}!#~`+"`", r)
	}) < 0 || a == "<sample>" {
		return a
	}
	return "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
}

// Worst is the state that most needs a look among steps: Failed, then
// Partial, then Running, then OK; NA when there is nothing else.
func Worst(steps []Step) State {
	rank := func(s State) int {
		return [...]int{Running: 2, OK: 1, Partial: 3, Failed: 4, NA: 0}[min(s, NA)]
	}
	w := NA
	for _, s := range steps {
		if rank(s.State) > rank(w) {
			w = s.State
		}
	}
	return w
}

// Tally counts the steps in each state.
type Tally struct{ Running, OK, Partial, Failed, NA int }

// Count is the tally of steps. A step with parts is counted by its
// parts' worst and its own state both: it is one row either way.
func Count(steps []Step) Tally {
	var t Tally
	for _, s := range steps {
		switch s.State {
		case Running:
			t.Running++
		case OK:
			t.OK++
		case Partial:
			t.Partial++
		case Failed:
			t.Failed++
		default:
			t.NA++
		}
	}
	return t
}

// Find is the step with id.
func Find(steps []Step, id string) (Step, bool) {
	for _, s := range steps {
		if s.ID == id {
			return s, true
		}
	}
	return Step{}, false
}
