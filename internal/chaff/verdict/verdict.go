// Package verdict is the chaff filter's verdict on one string (Score),
// a leaf: the views, the session store and the bus take it without the
// filter, the index or SQLite (ADR 0003). chaff aliases it.
package verdict

import (
	"fmt"
	"strconv"
)

// CommonShare is how common a string must be in goodware to be chaff: in
// at least one of every CommonShare goodware files of the build. Under
// that it is in goodware and still shown, with its count: on 538,962
// files "%ComSpec%" is in 2 and "NTPASSWORD" in 37, and neither says
// nothing about a sample. A build of under
// CommonShare files has no floor.
const CommonShare = 1000

// Verdict is how the filter judged a string.
type Verdict uint8

const (
	Kept     Verdict = iota // not chaff
	ExactHit                // the string, raw or normalized, is in goodware
)

// Score is one string's chaff verdict, ready for a view to render.
type Score struct {
	Verdict    Verdict
	Files      uint32 // Exact: goodware files holding the string
	OSMask     uint64 // Exact: the OS directories they came from
	Normalized bool   // Exact: matched only after normalization
	// Rare: the hit is in rare.fuse, so the string is in fewer than Below
	// goodware files and Files and OSMask are unknown (zero).
	Rare  bool
	Below uint32
	// Few: the hit is in fewer goodware files than the build's floor
	// (CommonShare), so the string is not chaff. Its count is still shown.
	Few bool
	// Coverage is the share of the string's bytes that goodware n-grams
	// cover, in [0, 1]. It is a hint and never the verdict: a string no
	// goodware file holds is kept whatever its pieces are found in. On
	// 539k goodware files every window of "privilege::debug" and of a
	// user agent the files do not hold is in two of them.
	// HasCoverage is false for an exact hit, a string
	// shorter than the window, or a build without an n-gram tier.
	Coverage    float64
	HasCoverage bool
	// Unknown: the build never saw strings like this one, so it has no
	// verdict (not "kept"): non-ASCII text, which a build made before strx
	// found it (manifest unicode = false) holds none of. Rebuild the
	// filter to judge it.
	Unknown bool
}

// Chaff reports whether the string is chaff: goodware holds it, raw or
// normalized, in enough files to be common there.
func (s Score) Chaff() bool { return s.Verdict == ExactHit && !s.Few }

// InGoodware reports whether some goodware file holds the string, chaff
// or not.
func (s Score) InGoodware() bool { return s.Verdict == ExactHit }

// String is the verdict in words: "chaff: exact (412 gw)",
// "kept: few (2 gw)", "kept: 0.31 covered" or "kept"; or "unknown: …"
// when the build cannot judge the string.
func (s Score) String() string {
	if s.Unknown {
		return "unknown: the chaff build predates non-ASCII strings (rebuild it)"
	}
	if s.Verdict == ExactHit {
		norm := ""
		if s.Normalized {
			norm = ", normalized"
		}
		what := "chaff: exact"
		if s.Few {
			what = "kept: few"
		}
		if s.Rare {
			return fmt.Sprintf("%s (<%d gw%s)", what, s.Below, norm)
		}
		return fmt.Sprintf("%s (%d gw%s)", what, s.Files, norm)
	}
	if s.HasCoverage {
		return fmt.Sprintf("kept: %.2f covered", s.Coverage)
	}
	return "kept"
}

// Column is the strings view's gw cell: the goodware file count for an
// exact hit ("412", "12k", or "<2" for a rare one), else the coverage
// ("0.94"), else "·"; "?" when the build cannot judge the string.
func (s Score) Column() string {
	switch {
	case s.Unknown:
		return "?"
	case s.Verdict == ExactHit && s.Rare:
		return "<" + strconv.FormatUint(uint64(s.Below), 10)
	case s.Verdict == ExactHit:
		return compactCount(s.Files)
	case s.HasCoverage:
		return strconv.FormatFloat(s.Coverage, 'f', 2, 64)
	}
	return "·"
}

func compactCount(n uint32) string {
	switch {
	case n < 10000:
		return strconv.FormatUint(uint64(n), 10)
	case n < 1000000:
		return strconv.FormatUint(uint64(n/1000), 10) + "k"
	}
	return strconv.FormatUint(uint64(n/1000000), 10) + "M"
}
