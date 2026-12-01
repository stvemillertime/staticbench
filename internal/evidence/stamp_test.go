package evidence

import (
	"slices"
	"testing"
	"time"
)

// TestStamp: one form for every time a sample carries, in full.
func TestStamp(t *testing.T) {
	if got := Stamp(1708012345); got != "2024-02-15 15:52:25 UTC" {
		t.Errorf("Stamp = %q", got)
	}
	// A FILETIME keeps its 100 ns: 2024-02-15 15:52:25.1234567.
	ft := uint64(1708012345)*10_000_000 + 1234567 + filetimeEpoch
	ts, ok := Filetime(ft)
	if !ok || StampTime(ts) != "2024-02-15 15:52:25.1234567 UTC" {
		t.Errorf("Filetime = %q %v", StampTime(ts), ok)
	}
	if whole, _ := Filetime(uint64(1708012345)*10_000_000 + filetimeEpoch); StampTime(whole) != Stamp(1708012345) {
		t.Errorf("whole second = %q", StampTime(whole))
	}
	if pre, ok := Filetime(1); !ok || StampTime(pre) != "1601-01-01 00:00:00.0000001 UTC" {
		t.Errorf("1601 = %q %v", StampTime(pre), ok)
	}
	if _, ok := Filetime(0); ok {
		t.Error("FILETIME 0 is a time")
	}
	if got := Stamp(1 << 50); got != "1125899906842624 s after 1970" {
		t.Errorf("far = %q", got)
	}
	for _, s := range []string{"2024-02-15 15:52:25 UTC", "2024-02-15 15:52:25.1234567 UTC", "2024-02-15T15:52:25Z"} {
		got, ok := ParseStamp(s)
		if !ok || got.Unix() != 1708012345 {
			t.Errorf("ParseStamp(%q) = %v %v", s, got, ok)
		}
	}
	if back, _ := ParseStamp(StampTime(ts)); !back.Equal(ts) {
		t.Errorf("round trip lost the fraction: %v", back)
	}
	for _, s := range []string{"1708012345", "0x65ce3339", "2024-02-15T15:52:25Z", "2024-02-15 15:52:25 UTC", "2024-02-15 15:52:25"} {
		if got, ok := ParseTime(s); !ok || got != 1708012345 {
			t.Errorf("ParseTime(%q) = %d %v", s, got, ok)
		}
	}
	if _, ok := ParseTime("yesterday"); ok {
		t.Error("ParseTime took a word")
	}
	if Month(1708012345) != "2024-02" || !MonthOnly(1706745600) || MonthOnly(1708012345) {
		t.Error("month")
	}
	if StampWall(time.Date(2024, 2, 15, 15, 52, 24, 0, time.UTC)) != "2024-02-15 15:52:24" {
		t.Error("StampWall")
	}
}

// TestJunkTime: the values that are not a time anyone chose.
func TestJunkTime(t *testing.T) {
	for _, v := range []int64{0, 0xFFFFFFFF, DelphiTime, -1, minTime - 1, maxTime} {
		if junk, why := JunkTime(v); !junk || why == "" {
			t.Errorf("JunkTime(%d) = %v %q", v, junk, why)
		}
	}
	for _, v := range []int64{minTime, 1708012345, maxTime - 1, DelphiTime + 1} {
		if junk, why := JunkTime(v); junk || why != "" {
			t.Errorf("JunkTime(%d) = %v %q", v, junk, why)
		}
	}
	if Stamp(DelphiTime) != "1992-06-19 22:22:17 UTC" {
		t.Errorf("Delphi = %s", Stamp(DelphiTime))
	}
}

// TestStampPaths: every month-bucketed path has a stamp id, pe.timestamp
// is the id the migration seeds, and the ids never move.
func TestStampPaths(t *testing.T) {
	for _, p := range TimestampPaths {
		if _, ok := StampPathID(p); !ok {
			t.Errorf("%s has no stamp id", p)
		}
	}
	if id, _ := StampPathID("pe.timestamp"); id != StampBuilt || StampPath(StampBuilt) != "pe.timestamp" {
		t.Error("pe.timestamp is not id 1")
	}
	// Pinned: an id is what the index stores.
	pins := map[int]string{2: "pe.export_timestamp", 13: "lnk.creation_time", 16: "macho.dylibs.timestamp", 18: "sb.ole.summary.last_saved"}
	for id, p := range pins {
		if StampPath(id) != p {
			t.Errorf("id %d = %q, want %q", id, StampPath(id), p)
		}
	}
	if id, ok := StampPathID("sb.lnk.write_time"); !ok || StampPath(id) != "lnk.write_time" {
		t.Error("a mirror is not its field")
	}
	if StampPath(0) != "" || StampPath(999) != "" {
		t.Error("unknown id has a path")
	}
	if _, ok := StampPathID("pe.checksum"); ok {
		t.Error("pe.checksum is a time")
	}
}

// TestEvidenceTimes: a timestamp feature carries every exact value.
func TestEvidenceTimes(t *testing.T) {
	k, _ := FeatureKey("pe.timestamp", "2024-02")
	e := New(k, "pe", "1708012345")
	if got := e.Times(); !slices.Equal(got, []int64{1708012345}) {
		t.Errorf("one value: %v", got)
	}
	e.AddTime(1708012345)
	e.AddTime(1708012999)
	e.AddTime(1708012345)
	if got := e.Times(); !slices.Equal(got, []int64{1708012345, 1708012999}) || e.Meta[MetaTimes] != "1708012345 1708012999" {
		t.Errorf("two values: %v %q", got, e.Meta[MetaTimes])
	}
	for i := range int64(200) {
		e.AddTime(i)
	}
	if len(e.Times()) != MaxTimesPerKey {
		t.Errorf("uncapped: %d", len(e.Times()))
	}
	ok, _ := FeatureKey("sb.ole.summary.created", "2024-02-15 15:52:25.5 UTC")
	o := New(ok, "ole", "2024-02-15 15:52:25.5 UTC")
	if got := o.Times(); !slices.Equal(got, []int64{1708012345}) {
		t.Errorf("ole: %v", got)
	}
	nk, _ := FeatureKey("pe.checksum", "1708012345")
	n := New(nk, "pe", "1708012345")
	n.Meta = map[string]string{MetaTimes: "1708012345"} // an engine plugin's meta cannot make a time
	if _, ok := n.TimeText(); n.Times() != nil || ok {
		t.Error("a checksum has times")
	}
	for in, want := range map[[2]string]string{
		{"pe.timestamp", "1708012345"}:      "2024-02-15 15:52:25 UTC",
		{"sb.lnk.write_time", "1708012345"}: "2024-02-15 15:52:25 UTC",
		{"pe.timestamp", "0"}:               "0 (not a time)",
		{"pe.timestamp", "708992537"}:       "1992-06-19 22:22:17 UTC (Delphi's constant)",
		{"pe.checksum", "1708012345"}:       "",
		{"pe.timestamp", "soon"}:            "",
	} {
		if got, ok := FeatureTimeText(in[0], in[1]); got != want || ok != (want != "") {
			t.Errorf("FeatureTimeText(%v) = %q %v", in, got, ok)
		}
	}
}
