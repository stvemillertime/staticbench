package triage

import (
	"maps"

	"staticbench/internal/chaff"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/runlog"
	"staticbench/internal/session"
)

// Report is the JSON document of staticbench triage and staticbench
// evidence: the sample, each engine slot with its gaps, and the evidence
// records with their prevalence.
type Report struct {
	Sample evidence.BufferID   `json:"sample"` // sha256
	Path   string              `json:"path"`
	Size   int64               `json:"size"`
	MD5    string              `json:"md5,omitempty"`
	SHA1   string              `json:"sha1,omitempty"`
	TLSH   string              `json:"tlsh,omitempty"`
	Format evidence.FormatInfo `json:"format"`
	// Profile and Filter are the filter profile the records went through
	// and its filter as text; Hidden counts the records it left out.
	Profile string         `json:"profile,omitempty"`
	Filter  string         `json:"filter,omitempty"`
	Hidden  int            `json:"hidden"`
	Engines []EngineReport `json:"engines"`
	// Steps is the ledger: every processor and subsystem of the open and
	// how it ended. Strings is how the strings divide
	// by kind and by the source that found them, counted from the
	// records: nil when the run has no strings slot.
	Steps    []runlog.Step        `json:"steps"`
	Strings  *session.StringStats `json:"strings,omitempty"`
	Evidence []Record             `json:"evidence"`
}

// EngineReport is one engine slot: what ran, how many records it sent
// (before keys were merged), and why it has none or only some.
type EngineReport struct {
	Slot    string         `json:"slot"`
	Name    string         `json:"name,omitempty"`
	Version string         `json:"version,omitempty"`
	Gaps    []evidence.Gap `json:"gaps,omitempty"`
	Error   string         `json:"error,omitempty"`
	Count   int            `json:"count"`
	Cached  bool           `json:"cached,omitempty"`
}

// Record is one evidence key as the store holds it: the Evidence with its
// prevalence, and for a string its chaff verdict, which is a string's
// prevalence (strings are never indexed).
type Record struct {
	evidence.Evidence
	Chaff *Chaff `json:"chaff,omitempty"`
}

// Chaff is a string's goodware verdict.
type Chaff struct {
	Verdict string `json:"verdict"` // "kept", "exact", "few" (in goodware, in too few files to be chaff), "unknown" (the build cannot judge it)
	// GoodFiles is the goodware files holding the string (an exact hit);
	// for a rare one only "fewer than Below" is known.
	GoodFiles  uint32   `json:"good_files,omitempty"`
	Below      uint32   `json:"below,omitempty"`
	Normalized bool     `json:"normalized,omitempty"`
	Coverage   *float64 `json:"coverage,omitempty"` // share of its bytes goodware n-grams cover
	Text       string   `json:"text"`               // as the Inspector writes it
}

func chaffOf(s *chaff.Score) *Chaff {
	if s == nil {
		return nil
	}
	c := &Chaff{Verdict: "kept", Normalized: s.Normalized, Text: s.String()}
	if s.Verdict == chaff.ExactHit {
		c.Verdict = "exact"
		if s.Few {
			c.Verdict = "few"
		}
		if s.Rare {
			c.Below = s.Below
		} else {
			c.GoodFiles = s.Files
		}
	}
	if s.Unknown {
		c.Verdict = "unknown"
	}
	if s.HasCoverage {
		v := s.Coverage
		c.Coverage = &v
	}
	return c
}

// View says which of a store's records a report lists.
type View struct {
	// Kinds keeps these kinds; nil keeps every kind. A record of another
	// kind is not listed and not counted as hidden.
	Kinds map[evidence.Kind]bool
	// Lens is a filter profile: its filter decides what is listed and its
	// sort the order. Nil lists everything in the store's order.
	Lens *profile.Lens
	Env  *profile.Env
}

// Records are the store's records through v, and how many v's profile
// hides.
func Records(st *session.Store, v View) (recs []Record, hidden int) {
	ents := make([]*session.Entry, 0, st.Len())
	var sc session.Scratch
	st.Each(&sc, func(e *session.Entry) bool {
		if v.Kinds == nil || v.Kinds[e.Kind] {
			ents = append(ents, st.Own(e, &sc))
		}
		return true
	})
	if v.Lens != nil {
		env := v.Env
		if env == nil {
			env = &profile.Env{Buffer: st.Buffer()}
		}
		var hid []*session.Entry
		ents, hid = v.Lens.Apply(ents, env)
		hidden = len(hid)
	}
	recs = make([]Record, len(ents))
	for i, e := range ents {
		recs[i] = Record{Evidence: e.Evidence, Chaff: chaffOf(e.Chaff)}
		// A string's type is the one the views show (evidence.StringType):
		// copied, where FLOSS's word, which its child keeps, was stack.
		if t := e.StringType(); e.Kind == evidence.KindString && e.Meta["type"] != "" && t != e.Meta["type"] {
			recs[i].Meta = maps.Clone(e.Meta)
			recs[i].Meta["type"] = t
		}
	}
	return recs, hidden
}

// EngineReports are the store's slots in the order they were heard from.
func EngineReports(st *session.Store) []EngineReport {
	sts := st.Statuses()
	out := make([]EngineReport, len(sts))
	for i, es := range sts {
		er := EngineReport{Slot: es.Slot, Name: es.Impl, Version: es.Version, Gaps: es.Gaps, Count: es.Count, Cached: es.Cached}
		if es.Err != nil {
			er.Error = es.Err.Error()
		}
		out[i] = er
	}
	return out
}

// Report is the run as a document through v.
func (r *Result) Report(v View) Report {
	rep := Report{
		Sample: r.Buffer.ID, Path: r.Path, Size: r.Buffer.Size, Format: r.Buffer.Format,
		Engines: EngineReports(r.Store),
		Steps:   r.Steps(),
	}
	if _, ok := r.Store.Status(adapters.SlotStrings); ok {
		st := r.Store.StringStats()
		rep.Strings = &st
	}
	if r.Digests.SHA256 == r.Buffer.ID { // the digests were computed
		rep.MD5, rep.SHA1, rep.TLSH = r.Digests.MD5Hex(), r.Digests.SHA1Hex(), r.Digests.TLSH
	}
	if v.Lens != nil {
		rep.Profile, rep.Filter = v.Lens.Title(), v.Lens.FilterText()
	}
	rep.Evidence, rep.Hidden = Records(r.Store, v)
	return rep
}
