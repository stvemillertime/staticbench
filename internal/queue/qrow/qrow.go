// Package qrow is a row of the Queue page, a leaf the view
// takes its values from (ADR 0003): one file of a folder, what the
// screenless triage made of it, or why it was not triaged.
package qrow

import (
	"time"

	"staticbench/internal/evidence"
)

// State is how far a row got.
type State uint8

const (
	// Done: the file was triaged.
	Done State = iota
	// Skipped: the file was not opened, and Reason says why (empty, too
	// big, not a regular file, a link to a folder).
	Skipped
	// Failed: the file could not be read or triaged; Reason is the error.
	Failed
)

func (s State) String() string {
	switch s {
	case Skipped:
		return "skipped"
	case Failed:
		return "failed"
	}
	return "done"
}

// Hit is one prod rule the file matched, with its corpus counts (nil
// when the rule is not indexed yet).
type Hit struct {
	Rule string
	Prev *evidence.Prevalence
}

// Rare is a file's rarest evidence: an indexed key (a rule match, a
// module feature) that no goodware file has, with its counts.
type Rare struct {
	Key   string
	Kind  evidence.Kind
	Label string // the key without its kind's prefix ("pe.imphash=…", "prod/Rule")
	Prev  evidence.Prevalence
}

// Known is what the index knows of the file's sha256.
type Known uint8

const (
	// NoIndex: no index is open, so it is not known either way.
	NoIndex Known = iota
	// New: the index has no sample with these bytes.
	New
	// InIndex: the index has it; Polarity and Corpora say where.
	InIndex
)

// Row is one file of the queue.
type Row struct {
	Seq  int    // the walk's order, from 0
	Path string // absolute
	Rel  string // from the queued folder, with "/" separators
	Size int64
	// Mode is the file's type when it is not a regular file ("link",
	// "named pipe", "folder link"…), "" for a regular one.
	Mode   string
	State  State
	Reason string

	SHA256 evidence.BufferID // zero unless Done
	Format evidence.FormatInfo
	// Hits are the prod rules matched, most specific first (fewest
	// goodware, then fewest malware files, then by name), at most MaxHits;
	// HitCount is all of them.
	Hits     []Hit
	HitCount int
	// Rare is the rarest evidence: of the indexed keys no goodware file
	// has, the one on the fewest other malware files (at least one); nil
	// when there is none. RareShared is the same on at least two, which
	// is Rare once the index is known to hold the sample (its own counts
	// include it); the queue clears it when it sends the row.
	Rare       *Rare
	RareShared *Rare `json:"-"`
	// Kept is the strings the chaff filter kept (not in goodware), -1
	// when no filter is loaded.
	Kept     int
	Known    Known
	Polarity string   // InIndex: "mal", "good", "mal+good", or the corpus ("opened")
	Corpora  []string // InIndex: the corpora holding it
	Took     time.Duration
}

// MaxHits caps the hits a row keeps.
const MaxHits = 5

// KnownText is the known column's word.
func (r *Row) KnownText() string {
	switch {
	case r.State != Done:
		return "—"
	case r.Known == New:
		return "new"
	case r.Known == InIndex:
		return r.Polarity
	}
	return "—"
}
