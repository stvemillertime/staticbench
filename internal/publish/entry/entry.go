// Package entry is the detection library's rows as value types: a rule's
// place, its last test's status and state, and what the Library shows of
// it. It is a leaf (no index, SQLite or YARA-X), so the Library view
// draws the rules without them (ADR 0003). publish aliases
// it.
package entry

import (
	"fmt"
	"time"

	abreport "staticbench/internal/abdiff/report"
	"staticbench/internal/evidence"
	rtreport "staticbench/internal/ruletest/report"
)

// Where says which of a rule's three places it is in:
// the Library lists every rule the analyst has, not only the ones that
// match.
type Where string

const (
	Published Where = "published" // in prod: decorates every file
	Off       Where = "off"       // in prod, switched off (disable.go): matches nothing
	Draft     Where = "draft"     // in drafts: matches only in its own tests
)

// Pending is a draft that has the name of a published rule: its next
// version, saved and not yet published.
type Pending struct {
	File    string // relative to drafts
	Version string
	Text    string
}

// Entry is one rule: published, switched off, or a draft.
type Entry struct {
	Rule string
	// Where is the rule's place; Pending its saved next version, when a
	// draft of the same name waits in drafts.
	Where       Where
	Pending     *Pending
	File        string // relative to its set (prod, or drafts for a draft)
	Line        int
	TTP         []string
	Version     string
	Score       string
	Description string
	Author      string
	Case        string
	Key         string // yara:prod/<rule>
	Prev        evidence.Prevalence
	HasPrev     bool
	// Test: the unit test file's references (Match first) and goals.
	HasTest bool
	TestErr string
	Match   []rtreport.Ref
	NoMatch []rtreport.Ref
	Goals   []string
	// Status of the last test, and what it means now.
	Status    *Status
	State     State
	StateWhy  string
	Decisions []abreport.Decision
	Commit    string // last commit touching the rule: "<hash> <date> <subject>"
	// Text is the rule as written in its file, for the library to show.
	Text string
	// Profile is the rule's last time over the profile slice
	// (`rule profile`); ProfileStale says why it no
	// longer holds ("" while it does).
	Profile      *Profile
	ProfileStale string
}

// Profile is one rule's last profile: the time it adds to a scan of the
// slice (50 malware and 50 goodware files, the first by sha256), timed
// alone with the prelude, and what it was timed under.
type Profile struct {
	Own         time.Duration `json:"own_ns"`
	Total       time.Duration `json:"total_ns"`
	Baseline    time.Duration `json:"baseline_ns"`
	Compile     time.Duration `json:"compile_ns"`
	Slowest     string        `json:"slowest_sha256,omitempty"`
	SlowestTime time.Duration `json:"slowest_ns,omitempty"`
	MatchedMal  int           `json:"matched_mal"`
	MatchedGood int           `json:"matched_good"`
	Timeouts    int           `json:"timeouts,omitempty"`
	Warnings    []string      `json:"warnings,omitempty"`
	Files       int           `json:"files"`
	Bytes       int64         `json:"bytes"`
	Slice       string        `json:"slice"` // the slice's hash
	SourceHash  string        `json:"source_hash"`
	Prelude     string        `json:"prelude"`
	YaraX       string        `json:"yara_x"`
	At          time.Time     `json:"at"`
}

// Reference is the binary that opening the entry shows: its first match
// reference, else meta reference_sha256.
func (e Entry) Reference() (evidence.BufferID, bool) {
	for _, r := range e.Match {
		if id, err := r.ID(); err == nil {
			return id, true
		}
	}
	return evidence.BufferID{}, false
}

// Status is one rule's last test.
type Status struct {
	Verdict    rtreport.Verdict `json:"verdict"`
	Why        []string         `json:"why,omitempty"`
	SourceHash string           `json:"source_hash"`
	Prelude    string           `json:"prelude"` // sha256 of the prelude text
	YaraX      string           `json:"yara_x"`
	Corpus     bool             `json:"corpus"` // the corpora were scanned (else unit tests only)
	TP         int              `json:"tp"`
	FP         int              `json:"fp"`
	At         time.Time        `json:"at"`
	Via        string           `json:"via"` // "publish" or "test --all"
}

// State is a library entry's test state.
type State string

const (
	StatePass       State = "pass"
	StateFail       State = "fail"
	StateIncomplete State = "incomplete"
	StateUntested   State = "untested" // no test file: allowed, marked
	StateNever      State = "not tested yet"
	StateStale      State = "stale" // tested, but under another source, prelude or YARA-X
)

// ShortDur is a profile time in at most six cells: "840µs", "2.4ms",
// "37ms", "1.25s", "12.3s", "143s".
func ShortDur(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return fmt.Sprintf("%dµs", d.Microseconds())
	case d < 10*time.Millisecond:
		return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < 10*time.Second:
		return fmt.Sprintf("%.2fs", d.Seconds())
	case d < 100*time.Second:
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return fmt.Sprintf("%ds", int64(d.Seconds()))
}
