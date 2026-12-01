package publish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/analyze"
	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/ruleprof"
	"staticbench/internal/rulesets"
)

// Rule profiles. `rule profile` and the Library's B
// time each published rule alone over a fixed slice of the corpora
// (internal/ruleprof), and each rule's last time is kept beside the
// test status, with what it was timed under: the rule's source hash,
// the prelude, the YARA-X version and the slice. Like the status it is a
// cache, not a record: losing it only empties the Library's time column.

// ProfileFile is the profile cache, under the home's cache folder.
const ProfileFile = "library/profile.json"

var profileMu sync.Mutex

func (h *Home) profilePath() string {
	if h.Cache == "" {
		return ""
	}
	return filepath.Join(h.Cache, filepath.FromSlash(ProfileFile))
}

// LoadProfiles reads the profile cache; a missing or broken file is empty.
func (h *Home) LoadProfiles() map[string]Profile {
	out := map[string]Profile{}
	p := h.profilePath()
	if p == "" {
		return out
	}
	b, err := os.ReadFile(p) //nolint:gosec // the home's cache
	if err != nil {
		return out
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return map[string]Profile{}
	}
	return out
}

func (h *Home) updateProfiles(fn func(map[string]Profile)) error {
	p := h.profilePath()
	if p == "" {
		return nil
	}
	profileMu.Lock()
	defer profileMu.Unlock()
	m := h.LoadProfiles()
	fn(m)
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(p, b)
}

// profileStale says why a rule's profile no longer holds, "" when it does.
func profileStale(p Profile, hash, prelude string) string {
	switch {
	case p.YaraX != analyze.YaraVersion():
		return "timed under YARA-X " + p.YaraX + "; now " + analyze.YaraVersion()
	case p.Prelude != preludeHash(prelude):
		return "the prelude changed since it was timed"
	case p.SourceHash != hash:
		return "the rule or a helper it uses changed since it was timed"
	}
	return ""
}

// ProfileRequest is `rule profile`.
type ProfileRequest struct {
	ID      uint64
	Rules   []string // nil: every published rule
	PerSide int      // malware files, and goodware files (default 50)
	MaxSize int64    // the largest file the slice takes (default 64 MiB)
	Reps    int
	Workers int
	// NoRecord leaves the profile cache as it is.
	NoRecord bool
}

// PickSlice is the profile slice of the home's corpora: the first n
// malware and n goodware samples by sha256, of at most maxSize bytes,
// that the store holds.
func (h *Home) PickSlice(ctx context.Context, n int, maxSize int64) (ruleprof.Slice, error) {
	if h.DB == nil || h.Store == nil {
		return ruleprof.Slice{}, errors.New("no index or store: the slice is drawn from the corpora")
	}
	mal, good, err := h.DB.ProfileSlice(ctx, n, maxSize, h.Store.Has)
	if err != nil {
		return ruleprof.Slice{}, err
	}
	s := ruleprof.Slice{MaxSize: maxSize, PerSide: n}
	for _, x := range append(mal, good...) {
		s.Samples = append(s.Samples, ruleprof.Sample{SHA256: x.SHA256.String(), Size: x.Size, Format: x.Format, Mal: x.Mal})
	}
	return s, nil
}

// Profile times every published rule (or the named ones) alone over the
// slice and records each rule's time for the Library (unless NoRecord).
// A cancelled profile records the rules timed before it stopped.
// publish gets ruleprof's Progress and Done.
func (h *Home) Profile(ctx context.Context, req ProfileRequest, publish func(tea.Msg)) (*ruleprof.Report, error) {
	fail := func(err error) (*ruleprof.Report, error) {
		if publish != nil {
			publish(ruleprof.Done{ID: req.ID, Err: err})
		}
		return nil, err
	}
	if req.PerSide <= 0 {
		req.PerSide = ruleprof.DefaultPerSide
	}
	if req.MaxSize <= 0 {
		req.MaxSize = ruleprof.DefaultMaxSize
	}
	set, err := rulesets.SetFor(h.Rulesets, rulesets.ProdName)
	if err != nil {
		return fail(err)
	}
	src, err := rulesets.Load(set, filepath.Join(h.prodDir(), filepath.FromSlash(rulesets.PreludeRel)))
	if errors.Is(err, fs.ErrNotExist) {
		return fail(errors.New("there is no prod rule set yet: publish a rule first (the wizard's P, or rule publish)"))
	}
	if err != nil {
		return fail(err)
	}
	rules, err := src.ReadRules()
	if err != nil {
		return fail(err)
	}
	hashes := map[string]string{}
	preq := ruleprof.Request{ID: req.ID, Namespace: rulesets.ProdName, Prelude: src.Prelude.Raw, Reps: req.Reps, Workers: req.Workers, Timeout: h.Timeout}
	for _, r := range rules {
		if r.Private || r.Global || req.Rules != nil && !slices.Contains(req.Rules, r.Name) {
			continue
		}
		b, err := src.Closure([]string{r.Name})
		if err != nil {
			return fail(fmt.Errorf("%s: %w", r.Name, err))
		}
		hashes[r.Name] = fmtHash(r.SourceHash)
		preq.Rules = append(preq.Rules, ruleprof.Rule{Name: r.Name, Body: b.Body(false)})
	}
	for _, n := range req.Rules {
		if _, ok := hashes[n]; !ok {
			return fail(fmt.Errorf("%w: prod/%s", rulesets.ErrNoRule, n))
		}
	}
	if len(preq.Rules) == 0 {
		return fail(errors.New("prod has no published rule to profile"))
	}
	if preq.Slice, err = h.PickSlice(ctx, req.PerSide, req.MaxSize); err != nil {
		return fail(err)
	}
	if h.Files != nil {
		preq.Files = h.Files
		preq.Path = func(s ruleprof.Sample) string {
			id, err := evidence.ParseBufferID(s.SHA256)
			if err != nil {
				return ""
			}
			return h.Store.Path(id)
		}
	}
	preq.Open = func(s ruleprof.Sample) ([]byte, func() error, error) {
		id, err := evidence.ParseBufferID(s.SHA256)
		if err != nil {
			return nil, nil, err
		}
		return buffer.Map(h.Store.Path(id))
	}
	rep, err := ruleprof.Run(ctx, preq, publish)
	if rep != nil && !req.NoRecord {
		at := h.now()
		_, _, bytes := rep.Slice.Count()
		files := len(rep.Slice.Samples) - rep.Missing
		ph := preludeHash(src.Prelude.Raw)
		if werr := h.updateProfiles(func(m map[string]Profile) {
			for _, rp := range rep.Rules {
				if rp.Err != "" {
					delete(m, rp.Rule)
					continue
				}
				m[rp.Rule] = Profile{Own: rp.Own, Total: rp.Total, Baseline: rep.Baseline, Compile: rp.Compile,
					Slowest: rp.Slowest, SlowestTime: rp.SlowestTime, MatchedMal: rp.MatchedMal, MatchedGood: rp.MatchedGood,
					Timeouts: rp.Timeouts, Warnings: rp.Warnings, Files: files, Bytes: bytes, Slice: rep.SliceHash,
					SourceHash: hashes[rp.Rule], Prelude: ph, YaraX: rep.YaraX, At: at}
			}
		}); werr != nil && err == nil {
			err = werr
		}
	}
	return rep, err
}
