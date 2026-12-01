package probe

import (
	"fmt"
	"strings"
)

// State is where a probe is.
type State uint8

const (
	Queued  State = iota // waiting to join the carousel
	Running              // in the carousel's rule set
	Done                 // every corpus sample scanned
	Common               // stopped at the goodware threshold: counts are lower bounds
	Failed               // the pattern does not compile, or the scan failed
)

var stateNames = [...]string{"queued", "running", "done", "common", "failed"}

func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return "?"
}

// Finished: the probe will not change any more this session.
func (s State) Finished() bool { return s == Done || s == Common || s == Failed }

// Status is a probe's live counts.
type Status struct {
	Hash  [32]byte
	State State
	Mal   int // malware files matched
	Good  int // goodware files matched
	// Scanned of Total corpus samples are covered this pass.
	Scanned, Total int
	// Stored: answered from index.db without scanning.
	Stored bool
	// Unscanned counts the files of this pass that timed out or
	// failed: not non-matches, so the counts are lower bounds.
	// Only the live pass knows it; a stored probe does not keep it.
	Unscanned int
	// CommonGood is the threshold a Common probe stopped at.
	CommonGood int
	Err        string
}

// Fraction is the share of the pass scanned, 0 to 1.
func (s Status) Fraction() float64 {
	if s.Total <= 0 {
		return 1
	}
	return min(float64(s.Scanned)/float64(s.Total), 1)
}

// Counts is "3 mal / 0 good".
func (s Status) Counts() string {
	return fmt.Sprintf("%d mal / %d good", s.Mal, s.Good)
}

// Badge is the cart item's badge ("3 mal / 0 good · 41%
// scanned"), with " · 2 unscanned" when files timed out or failed.
func (s Status) Badge() string {
	b := s.badge()
	if s.Unscanned > 0 && (s.State == Running && s.Scanned > 0 || s.State == Done || s.State == Common) {
		b += fmt.Sprintf(" · %d unscanned", s.Unscanned)
	}
	return b
}

func (s Status) badge() string {
	switch s.State {
	case Queued:
		return "probe queued"
	case Running:
		if s.Scanned == 0 {
			return "probe starting"
		}
		return fmt.Sprintf("%s · %d%% scanned", s.Counts(), int(s.Fraction()*100))
	case Done:
		return s.Counts()
	case Common:
		return fmt.Sprintf("common: %d+ good (%d mal)", max(s.Good, s.CommonGood), s.Mal)
	case Failed:
		return "probe failed: " + firstLine(s.Err)
	}
	return ""
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// Update is published on the bus whenever a probe's status changes, at
// most every few seconds while it runs. Toast is set once, when a probe
// the carousel scanned this session finishes.
type Update struct {
	Status
	Toast bool
}

// PauseMsg is published when the carousel is held (a wizard test runs)
// or released.
type PauseMsg struct{ Paused bool }
