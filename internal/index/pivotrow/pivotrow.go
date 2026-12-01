// Package pivotrow is a pivot's rows as the pivot view draws them, a
// leaf: the view takes them without the index or SQLite (ADR 0003).
// index aliases them.
package pivotrow

import (
	"fmt"
	"strconv"
	"strings"

	"staticbench/internal/evidence"
)

// MonthOnlyNote ends a build time the index knows only the month of.
const MonthOnlyNote = " (month only)"

// BuiltText draws a sample's build time in full (evidence.Stamp), or its
// month and MonthOnlyNote when the value is exactly the first of a month
// at midnight, which is what an index written before exact times were
// kept holds (a re-index fills in the seconds), so a month is never
// shown as an exact time. "" when unix is 0 or less.
func BuiltText(unix int64) string {
	if unix <= 0 {
		return ""
	}
	if evidence.MonthOnly(unix) {
		return evidence.Month(unix) + MonthOnlyNote
	}
	return evidence.Stamp(unix)
}

// Row is one corpus sample that carries a pivoted key.
type Row struct {
	// ID is the sample's row ID in this index: what SharedEvidence and
	// PivotSamples take. It is not part of a row's JSON.
	ID        int64             `json:"-"`
	SHA256    evidence.BufferID `json:"sha256"`
	Size      int64             `json:"size"`
	Format    string            `json:"format,omitempty"`
	TLSH      string            `json:"tlsh,omitempty"`
	FirstSeen int64             `json:"first_seen,omitempty"` // unix seconds; 0 = unknown
	// Built is when the file says it was built (the PE TimeDateStamp,
	// unix seconds; an older index holds only
	// the month, see BuiltText); 0 = it does not say. Views show this, not
	// FirstSeen, which is only when the file reached this disk.
	Built int64 `json:"built,omitempty"`
	// Root is the folder of the corpus Source is a path under: the file
	// the sample was ingested from is Root/Source.
	Root    string   `json:"root,omitempty"`
	Mal     bool     `json:"mal"`              // in a malware corpus
	Good    bool     `json:"good"`             // in a goodware corpus
	Corpora []string `json:"corpora"`          // every corpus holding it, by name
	Source  string   `json:"source,omitempty"` // a corpus-relative path it came from
	// A time pivot's row (Result.Time): Field is the field of the sample
	// whose time matched (the nearest one when several did), At that time
	// in unix seconds and Delta how far it is from the pivoted time, in
	// seconds (negative: earlier).
	Field string `json:"field,omitempty"`
	At    int64  `json:"at,omitempty"`
	Delta int64  `json:"delta,omitempty"`
}

// Polarity is "mal", "good", "both" or "unknown" (a sample only in
// unknown corpora).
func (r Row) Polarity() string {
	switch {
	case r.Mal && r.Good:
		return "both"
	case r.Mal:
		return "mal"
	case r.Good:
		return "good"
	}
	return "unknown"
}

// Result is a pivot: the rows (in ingest order, the posting order)
// and how many samples share the key in scope.
type Result struct {
	Key   string `json:"key"`
	Total int    `json:"total"`
	Rows  []Row  `json:"rows"`
	// Common: the key is on more samples than the index lists
	// (index.CommonCap). It has no rows and Total is 0; its prevalence
	// holds the counts it had when it passed the cap.
	Common bool `json:"common,omitempty"`
	// Time: a time pivot (TimeTerm), whose rows have Field, At and Delta
	// and come nearest first. Common then says the pivoted second itself
	// is on more than CommonTime samples (Total says how many), and
	// Skipped how many other seconds in the window were left out for the
	// same reason: a compiler's or a packer's constant, not a build time.
	Time    bool `json:"time,omitempty"`
	Skipped int  `json:"skipped_seconds,omitempty"`
}

// Truncated reports whether Rows is a prefix of the samples sharing Key.
func (r Result) Truncated() bool { return len(r.Rows) < r.Total }

// CommonTime is the most samples one exact second may be on and still be
// listed by a time pivot.
const CommonTime = 1000

// timePrefix starts a time pivot's term. It is a pivot term, not an
// evidence key: no sample "has" it.
const timePrefix = "time:"

// TimeTerm writes a time pivot: "time:1708012345" for the exact second,
// "time:1708012345±86400" for any time within window seconds of it.
func TimeTerm(t, window int64) string {
	s := timePrefix + strconv.FormatInt(t, 10)
	if window > 0 {
		s += "±" + strconv.FormatInt(window, 10)
	}
	return s
}

// ParseTimeTerm reads what TimeTerm wrote ("+-" is taken for "±").
func ParseTimeTerm(s string) (t, window int64, ok bool) {
	v, ok := strings.CutPrefix(s, timePrefix)
	if !ok {
		return 0, 0, false
	}
	at, win, has := strings.Cut(v, "±")
	if !has {
		at, win, has = strings.Cut(v, "+-")
	}
	t, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	if has {
		if window, err = strconv.ParseInt(win, 10, 64); err != nil || window <= 0 {
			return 0, 0, false
		}
	}
	return t, window, true
}

// WindowText draws a time pivot's window: "±24h", "±90m", "±45s", ""
// for the exact second.
func WindowText(window int64) string {
	switch {
	case window <= 0:
		return ""
	case window%3600 == 0:
		return fmt.Sprintf("±%dh", window/3600)
	case window%60 == 0:
		return fmt.Sprintf("±%dm", window/60)
	}
	return fmt.Sprintf("±%ds", window)
}

// DeltaText draws a time row's distance: "+03:12:05", "-1d 00:00:07",
// "=" for the same second.
func DeltaText(d int64) string {
	if d == 0 {
		return "="
	}
	sign := "+"
	if d < 0 {
		sign, d = "-", -d
	}
	days, r := d/86400, d%86400
	hms := fmt.Sprintf("%02d:%02d:%02d", r/3600, r%3600/60, r%60)
	if days > 0 {
		return fmt.Sprintf("%s%dd %s", sign, days, hms)
	}
	return sign + hms
}
