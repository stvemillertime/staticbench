package publish

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"staticbench/internal/rulesets"
)

// TestProfileRecorded: Profile times each published rule alone over the
// slice drawn from the corpora (malware first, each side in sha256
// order), records it for the Library, and the Library marks it stale
// when the rule or the prelude changes. NoRecord writes nothing; an
// unknown rule is an error.
func TestProfileRecorded(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.draft(t, "MAL_Bravo", "bravo", "sbgen/bravo/marker", "fp_files == 0")
	if _, err := e.home.Promote(ctx, Request{Rule: "MAL_Bravo"}, nil); err != nil {
		t.Fatal(err)
	}
	s, err := e.home.PickSlice(ctx, 2, 1<<30)
	if err != nil || len(s.Samples) != 4 || !s.Samples[0].Mal || !s.Samples[1].Mal || s.Samples[2].Mal || s.Samples[3].Mal {
		t.Fatalf("slice %v %+v", err, s.Samples)
	}
	if s.Samples[0].SHA256 > s.Samples[1].SHA256 || s.Samples[2].SHA256 > s.Samples[3].SHA256 {
		t.Fatalf("not in sha256 order: %+v", s.Samples)
	}

	if _, err := e.home.Profile(ctx, ProfileRequest{NoRecord: true, Reps: 1}, nil); err != nil {
		t.Fatal(err)
	}
	if len(e.home.LoadProfiles()) != 0 {
		t.Fatal("NoRecord recorded")
	}
	rep, err := e.home.Profile(ctx, ProfileRequest{Reps: 1, PerSide: 500}, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{rep.Rules[0].Rule, rep.Rules[1].Rule}
	slices.Sort(names)
	if len(rep.Rules) != 2 || names[0] != "MAL_Bravo" || names[1] != "Pub_Alpha" {
		t.Fatalf("rules %+v", rep.Rules)
	}
	for _, r := range rep.Rules {
		needle := "sbgen/alpha/marker"
		if r.Rule == "MAL_Bravo" {
			needle = "sbgen/bravo/marker"
		}
		if r.Err != "" || r.Total <= 0 || r.MatchedMal+r.MatchedGood != e.wantMatches(t, needle) {
			t.Errorf("%s: %+v (want %d matches)", r.Rule, r, e.wantMatches(t, needle))
		}
	}
	lib, err := e.home.Library(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range lib.Entries {
		if en.Profile == nil || en.ProfileStale != "" || en.Profile.Slice != rep.SliceHash || en.Profile.Files != len(rep.Slice.Samples) {
			t.Errorf("%s: profile %+v stale %q", en.Rule, en.Profile, en.ProfileStale)
		}
	}

	// The rule changes: its time no longer holds.
	p := filepath.Join(e.prod, "alpha", "Pub_Alpha.yar")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "is_pe and $m", "is_pe and $m and filesize > 10", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	lib, _ = e.home.Library(ctx)
	for _, en := range lib.Entries {
		if en.Rule == "Pub_Alpha" && !strings.Contains(en.ProfileStale, "changed") {
			t.Errorf("after an edit: %q", en.ProfileStale)
		}
		if en.Rule == "MAL_Bravo" && en.ProfileStale != "" {
			t.Errorf("bravo stale: %q", en.ProfileStale)
		}
	}
	pp := filepath.Join(e.prod, rulesets.PreludeRel)
	b, _ = os.ReadFile(pp)
	if err := os.WriteFile(pp, append(b, []byte("\n// edited\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	lib, _ = e.home.Library(ctx)
	for _, en := range lib.Entries {
		if en.Rule == "MAL_Bravo" && !strings.Contains(en.ProfileStale, "prelude") {
			t.Errorf("after a prelude edit: %q", en.ProfileStale)
		}
	}

	if _, err := e.home.Profile(ctx, ProfileRequest{Rules: []string{"Nope"}}, nil); err == nil {
		t.Error("unknown rule accepted")
	}
}
