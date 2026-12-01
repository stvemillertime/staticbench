// Package plan is what a corpus scan reads and reports, as value types: a
// target and its phase, a phase's counts, why a scan stopped and a file
// it could not read. It is a leaf (evidence and the standard library), so
// the rule wizard's view draws a test's report without the index, SQLite
// or YARA-X (ADR 0003). scan and index alias it.
package plan

import (
	"time"

	"staticbench/internal/evidence"
)

// ScanTarget is a stored sample the corpus test scanner may read.
// Mal and Good come from every corpus
// the sample is in, the way prevalence counts it, not only the corpora a
// scan selected; a sample in both counts on both sides.
type ScanTarget struct {
	ID     int64
	SHA256 evidence.BufferID
	Size   int64
	Format string
	Mal    bool
	Good   bool
	Gen    int64 // sample.ingested_gen: probes catch up on newer samples
}

// Phase is a scan's stage. Malware is scanned before goodware, so true
// positives arrive first; Other is any corpus of neither polarity (a
// references corpus, scanned only when named).
type Phase int

const (
	PhaseMal Phase = iota
	PhaseGood
	PhaseOther
	numPhases // the number of phases (NumPhases)
)

func (p Phase) String() string {
	switch p {
	case PhaseMal:
		return "malware"
	case PhaseGood:
		return "goodware"
	case PhaseOther:
		return "other"
	}
	return "?"
}

// MarshalText makes phases readable in JSON.
func (p Phase) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// NumPhases is how many phases a scan has: arrays of per-phase counts
// are this long.
const NumPhases = int(numPhases)

// Target is one sample to scan, with its phase and whether the guard
// still has to look at its bytes (an unknown-format file a file-type
// helper may match; see rulesets.Guard.Check).
type Target struct {
	ScanTarget
	Phase Phase
	Check bool
}

// Stop says why a scan ended before its plan did.
type Stop string

const (
	Completed     Stop = ""
	StopGoodLimit Stop = "goodware-limit"
	StopCancelled Stop = "cancelled"
)

// FileError is a file the scan could not read or scan. A timed-out file
// is one (Timeout set): it was not scanned to the end, so it is neither a
// match nor a non-match.
type FileError struct {
	SampleID int64  `json:"sample_id"`
	SHA256   string `json:"sha256"`
	Err      string `json:"error"`
	Timeout  bool   `json:"timeout,omitempty"`
}

// PhaseStats count one phase of a scan.
type PhaseStats struct {
	Planned      int   `json:"planned"`
	PlannedBytes int64 `json:"planned_bytes"`
	GuardSkipped int   `json:"guard_skipped"` // ruled out before the scan, by format and size
	DataSkipped  int   `json:"data_skipped"`  // unknown-format files whose bytes failed the guard
	Scanned      int   `json:"scanned"`
	Bytes        int64 `json:"bytes"`
	Matched      int   `json:"matched"` // files that matched any rule
	Missing      int   `json:"missing"` // not in the store
	Errors       int   `json:"errors"`
	Timeouts     int   `json:"timeouts"`
	Done         int   `json:"done"` // targets finished, any outcome
	// Start is when a worker took the phase's first file, from the
	// scan's start; Elapsed runs from there to the phase's last file
	// (it ran from the scan's start, so the goodware
	// phase was charged the malware phase's time).
	Start    time.Duration `json:"start"`
	Elapsed  time.Duration `json:"elapsed"`
	ScanTime time.Duration `json:"scan_time"` // YARA-X time summed over the files (and so over the workers)
}

// Unscanned counts the phase's files that were planned and stored but not
// scanned to the end: timeouts and scan or read errors. None of them is a
// non-match.
func (ps PhaseStats) Unscanned() int { return ps.Timeouts + ps.Errors }
