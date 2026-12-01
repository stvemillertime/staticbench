package evidence

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A sample's times. Every time a sample carries is
// drawn by this file and no other: internal/archtest fails a time layout
// anywhere else, so a time cut to the minute or the day cannot come back.

// The layouts. A month is the bucket of a timestamp feature key
// (feature:pe.timestamp=2024-02), never how a time is shown.
const (
	stampLayout = "2006-01-02 15:04:05"
	monthLayout = "2006-01"
	zone        = " UTC"
)

// Stamp draws unix seconds in full: "2024-02-15 15:52:25 UTC". A time
// with no four-digit year is its seconds.
func Stamp(unix int64) string { return StampTime(time.Unix(unix, 0)) }

// StampTime is Stamp for a time, with the fraction of a second the source
// has (a FILETIME's 100 ns): "2024-02-15 15:52:25.1234567 UTC".
func StampTime(t time.Time) string {
	t = t.UTC()
	if y := t.Year(); y < 0 || y > 9999 {
		return fmt.Sprintf("%d s after 1970", t.Unix())
	}
	s := t.Format(stampLayout)
	if ns := t.Nanosecond(); ns != 0 {
		s += "." + strings.TrimRight(fmt.Sprintf("%09d", ns), "0")
	}
	return s + zone
}

// StampWall draws a time that names no zone (a FAT date is the local
// time of the machine that wrote it): Stamp without " UTC".
func StampWall(t time.Time) string { return t.Format(stampLayout) }

// filetimeEpoch is 1970-01-01 in FILETIME's 100 ns ticks since 1601.
const filetimeEpoch = 116444736000000000

// Filetime is a Windows FILETIME (100 ns ticks since 1601) as a time, to
// the tick. ok is false for 0 and for a value past the year 9999's range.
func Filetime(ft uint64) (time.Time, bool) {
	if ft == 0 || ft > 1<<62 {
		return time.Time{}, false
	}
	d := int64(ft) - filetimeEpoch //nolint:gosec // bounded above
	sec, tick := d/10_000_000, d%10_000_000
	if tick < 0 {
		sec, tick = sec-1, tick+10_000_000
	}
	return time.Unix(sec, tick*100).UTC(), true
}

// ParseStamp reads what Stamp and StampTime write, and the RFC 3339 an
// older index holds for a document's times.
func ParseStamp(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if v, ok := strings.CutSuffix(s, zone); ok {
		if t, err := time.Parse(stampLayout, v); err == nil { // Parse takes a fraction the layout does not name
			return t.UTC(), true
		}
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

// ParseTime reads a time an analyst typed: unix seconds (decimal or 0x
// hex), RFC 3339, or Stamp's own text with or without " UTC".
func ParseTime(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseInt(s, 0, 64); err == nil {
		return n, true
	}
	if t, ok := ParseStamp(s); ok {
		return t.Unix(), true
	}
	if t, ok := ParseStamp(s + zone); ok {
		return t.Unix(), true
	}
	return 0, false
}

// Month is the bucket of a timestamp feature key: "2024-02" (UTC).
func Month(unix int64) string { return time.Unix(unix, 0).UTC().Format(monthLayout) }

// ParseMonth reads a timestamp key's bucket: the first second of the
// month.
func ParseMonth(s string) (time.Time, bool) {
	t, err := time.Parse(monthLayout, s)
	return t, err == nil
}

// MonthOnly reports whether unix is exactly the first second of a month:
// what an index holds for a build time it knows only the month of.
func MonthOnly(unix int64) bool {
	t := time.Unix(unix, 0).UTC()
	return unix > 0 && t.Day() == 1 && t.Hour() == 0 && t.Minute() == 0 && t.Second() == 0
}

// DelphiTime is the TimeDateStamp Delphi's linker wrote into every PE it
// made until 2010: 1992-06-19 22:22:17 UTC.
const DelphiTime = 0x2A425E19

// The years a timestamp is taken as one a tool wrote: 1980 to 2099.
const (
	minTime = 315532800  // 1980-01-01 00:00:00 UTC
	maxTime = 4102444800 // 2100-01-01 00:00:00 UTC
)

// JunkTime reports whether t (unix seconds) is a value that says nothing
// about when a file was made, and why. Junk is never stored in the index
// and never pivoted on: every Delphi program shares one second.
func JunkTime(t int64) (junk bool, why string) {
	switch {
	case t == 0:
		return true, "zero: no time was written"
	case t == 0xFFFFFFFF:
		return true, "0xFFFFFFFF: every bit set, not a time"
	case t == DelphiTime:
		return true, "Delphi's constant: its linker wrote " + Stamp(DelphiTime) + " into every file"
	case t < minTime || t >= maxTime:
		return true, "outside 1980–2099: not a time a tool wrote"
	}
	return false, ""
}

// stampPaths are the fields whose times the index keeps to the second
// (the stamp table, migration 0011), by the id it stores: the index of a
// path here. The list only grows at its end; an id is never reused.
// pe.timestamp is 1, which the migration seeds from sample.built.
var stampPaths = []string{
	"",
	"pe.timestamp",
	"pe.export_timestamp",
	"pe.resource_timestamp",
	"pe.signatures.not_before",
	"pe.signatures.not_after",
	"pe.signatures.certificates.not_before",
	"pe.signatures.certificates.not_after",
	"pe.signatures.signer_info.chain.not_before",
	"pe.signatures.signer_info.chain.not_after",
	"pe.signatures.countersignatures.sign_time",
	"pe.signatures.countersignatures.chain.not_before",
	"pe.signatures.countersignatures.chain.not_after",
	"lnk.creation_time",
	"lnk.access_time",
	"lnk.write_time",
	"macho.dylibs.timestamp",
	"sb.ole.summary.created",
	"sb.ole.summary.last_saved",
}

// StampBuilt is pe.timestamp's id in the stamp table.
const StampBuilt = 1

// StampPaths lists the fields the index keeps exact times of.
func StampPaths() []string { return slices.Clone(stampPaths[1:]) }

// StampPath is the field of a stamp table id; "" for one this binary
// does not know.
func StampPath(id int) string {
	if id <= 0 || id >= len(stampPaths) {
		return ""
	}
	return stampPaths[id]
}

// StampPathID is the stamp table id of a feature path. A native parser's
// mirror of a YARA-X field (sb.lnk.write_time) is that field.
func StampPathID(path string) (int, bool) {
	if i := slices.Index(stampPaths, path); i > 0 {
		return i, true
	}
	if rest, ok := strings.CutPrefix(path, "sb."); ok {
		if i := slices.Index(stampPaths, rest); i > 0 {
			return i, true
		}
	}
	return 0, false
}

// MetaTimes is the Meta key of a timestamp feature's exact values: every
// unix second the sample has under the key's month, in the order found,
// separated by spaces. The key itself holds only the month.
const MetaTimes = "times"

// MaxTimesPerKey bounds MetaTimes: a file signed a thousand times in one
// month does not get a thousand rows.
const MaxTimesPerKey = 64

// AddTime records one more exact value on a timestamp feature.
func (e *Evidence) AddTime(unix int64) {
	have := e.Times()
	if slices.Contains(have, unix) || len(have) >= MaxTimesPerKey {
		return
	}
	if e.Meta == nil {
		e.Meta = map[string]string{}
	}
	// have is the one value of an evidence with no list yet: kept first.
	parts := make([]string, 0, len(have)+1)
	for _, t := range append(have, unix) {
		parts = append(parts, strconv.FormatInt(t, 10))
	}
	e.Meta[MetaTimes] = strings.Join(parts, " ")
}

// Times is every exact time (unix seconds) a time feature carries: its
// MetaTimes, or its one value. None for evidence that is not a time.
func (e *Evidence) Times() []int64 {
	// Only a timestamp field has times: another feature's Meta (an
	// engine plugin's) cannot make one.
	if _, ok := e.StampField(); !ok {
		return nil
	}
	var out []int64
	for f := range strings.FieldsSeq(e.Meta[MetaTimes]) {
		if n, err := strconv.ParseInt(f, 10, 64); err == nil {
			out = append(out, n)
		}
	}
	if out != nil {
		return out
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(e.Value), 10, 64); err == nil {
		return []int64{n}
	}
	if t, ok := ParseStamp(e.Value); ok {
		return []int64{t.Unix()}
	}
	return nil
}

// StampField is the stamp table id of the field a time feature is of.
func (e *Evidence) StampField() (int, bool) {
	if e.Kind != KindFeature {
		return 0, false
	}
	path := e.Meta["path"]
	if path == "" {
		path, _, _ = strings.Cut(strings.TrimPrefix(e.Key, "feature:"), "=")
	}
	return StampPathID(path)
}

// timeLabel is unix seconds as a row says them: the time in full, or for
// junk its raw value (the date only where the date is what an analyst
// knows it by).
func timeLabel(t int64) string {
	if junk, _ := JunkTime(t); junk {
		if t == DelphiTime {
			return Stamp(t) + " (Delphi's constant)"
		}
		return strconv.FormatInt(t, 10) + " (not a time)"
	}
	return Stamp(t)
}

// FeatureTimeText is TimeText for a feature known by its path and value
// alone (a parser's feature before it is evidence): the time in full
// when path is a timestamp field and value its unix seconds.
func FeatureTimeText(path, value string) (string, bool) {
	if _, ok := StampPathID(path); !ok {
		return "", false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return "", false
	}
	return timeLabel(n), true
}

// TimeText is a time feature's value as it is shown: the time in full
// (Stamp), where the value itself is the bare unix seconds. A key with
// several exact times shows the first and how many more there are. ok is
// false for evidence that is not a time.
func (e *Evidence) TimeText() (string, bool) {
	ts := e.Times()
	if len(ts) == 0 {
		return "", false
	}
	s := timeLabel(ts[0])
	if _, err := strconv.ParseInt(strings.TrimSpace(e.Value), 10, 64); err != nil {
		if _, ok := ParseStamp(e.Value); ok {
			s = e.Value // a document's time, already drawn with its fraction
		}
	}
	if n := len(ts) - 1; n > 0 {
		s += fmt.Sprintf(" (+%d)", n)
	}
	return s, true
}
