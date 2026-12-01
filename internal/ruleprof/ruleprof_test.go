package ruleprof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/rulesets"
)

// slice is n malware and n goodware synthetic files in memory: the
// malware carry a marker, every file is 64 KiB.
func slice(n int) (Slice, map[string][]byte) {
	files := map[string][]byte{}
	var s Slice
	for i := range 2 * n {
		mal := i < n
		b := bytes.Repeat([]byte{byte(i)}, 64<<10)
		if mal {
			copy(b[1000:], "sbgen/profile/marker")
		}
		sum := sha256.Sum256(b)
		sha := hex.EncodeToString(sum[:])
		files[sha] = b
		s.Samples = append(s.Samples, Sample{SHA256: sha, Size: int64(len(b)), Format: "unknown", Mal: mal})
	}
	s.PerSide, s.MaxSize = n, DefaultMaxSize
	return s, files
}

func request(s Slice, files map[string][]byte, rules ...Rule) Request {
	return Request{ID: 7, Namespace: "prod", Prelude: rulesets.DefaultPrelude, Rules: rules, Slice: s, Reps: 2, Workers: 2,
		Open: func(x Sample) ([]byte, func() error, error) {
			b, ok := files[x.SHA256]
			if !ok {
				return nil, nil, errors.New("not stored")
			}
			return b, func() error { return nil }, nil
		}}
}

// TestRunSlowestFirst: a rule that loops over every byte is timed slower
// than one string, first in the report; each rule's matches are counted
// by side, its own warnings kept, a rule that does not compile alone is
// reported last with why, and Progress and Done arrive.
func TestRunSlowestFirst(t *testing.T) {
	s, files := slice(4)
	cheap := Rule{Name: "Cheap", Body: "rule Cheap { strings: $m = \"sbgen/profile/marker\" condition: $m }"}
	slow := Rule{Name: "Slow", Body: "rule Slow { condition: for all i in (0..filesize - 1) : (uint8(i) != 0xAB) }"}
	broken := Rule{Name: "Broken", Body: "rule Broken { condition: no_such_helper }"}
	var msgs []tea.Msg
	rep, err := Run(context.Background(), request(s, files, cheap, slow, broken), func(m tea.Msg) { msgs = append(msgs, m) })
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Rules) != 3 || rep.Rules[0].Rule != "Slow" || rep.Rules[1].Rule != "Cheap" || rep.Rules[2].Rule != "Broken" {
		t.Fatalf("order %+v", rep.Rules)
	}
	sl, ch, br := rep.Rules[0], rep.Rules[1], rep.Rules[2]
	if sl.Own <= ch.Own || sl.Total < rep.Baseline || sl.Slowest == "" || sl.SlowestTime <= 0 {
		t.Errorf("slow %+v cheap %+v baseline %v", sl, ch, rep.Baseline)
	}
	if ch.MatchedMal != 4 || ch.MatchedGood != 0 || sl.MatchedMal != 8-4 || sl.MatchedGood != 4 {
		t.Errorf("matches: cheap %d/%d slow %d/%d", ch.MatchedMal, ch.MatchedGood, sl.MatchedMal, sl.MatchedGood)
	}
	if br.Err == "" || br.Total != 0 || !strings.Contains(br.Err, "no_such_helper") {
		t.Errorf("broken %+v", br)
	}
	if rep.RulesProfiling || rep.YaraX == "" || rep.Workers != 2 || rep.Reps != 2 || rep.SliceHash != s.Hash() || rep.Cancelled {
		t.Errorf("report %+v", rep)
	}
	progress := 0
	for _, m := range msgs {
		if p, ok := m.(Progress); ok && p.ID == 7 && p.Total == 3 {
			progress++
		}
	}
	if d, ok := msgs[len(msgs)-1].(Done); progress != 3 || !ok || d.Report != rep || d.Err != nil {
		t.Errorf("%d progress, last %#v", progress, msgs[len(msgs)-1])
	}
}

// TestRunWarnings: YARA-X's warnings on the rule's own text are kept,
// not the prelude's.
func TestRunWarnings(t *testing.T) {
	s, files := slice(1)
	r := Rule{Name: "Zeros", Body: "rule Zeros { strings: $z = { 00 00 00 00 00 00 00 00 } condition: $z }"}
	rep, err := Run(context.Background(), request(s, files, r), nil)
	if err != nil {
		t.Fatal(err)
	}
	if w := rep.Rules[0].Warnings; len(w) != 1 || !strings.HasPrefix(w[0], "slow_pattern: ") {
		t.Fatalf("warnings %q", w)
	}
}

// TestRunMissingAndEmpty: a file that cannot be mapped is left out and
// counted; a slice with none is an error.
func TestRunMissingAndEmpty(t *testing.T) {
	s, files := slice(2)
	delete(files, s.Samples[0].SHA256)
	rep, err := Run(context.Background(), request(s, files, Rule{Name: "A", Body: "rule A { condition: true }"}), nil)
	if err != nil || rep.Missing != 1 || rep.Rules[0].MatchedMal != 1 || rep.Rules[0].MatchedGood != 2 {
		t.Fatalf("%v %+v", err, rep)
	}
	if _, err := Run(context.Background(), request(Slice{}, files, Rule{Name: "A", Body: "rule A { condition: true }"}), nil); !errors.Is(err, ErrNoSamples) {
		t.Fatalf("empty slice: %v", err)
	}
	if _, err := Run(context.Background(), Request{Prelude: "rule {", Slice: s, Rules: []Rule{{Name: "A"}}, Open: request(s, files).Open}, nil); err == nil || !strings.Contains(err.Error(), "prelude") {
		t.Fatalf("bad prelude: %v", err)
	}
}

// TestRunCancelled: a cancelled profile says so, with ctx's error.
func TestRunCancelled(t *testing.T) {
	s, files := slice(2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var rules []Rule
	for i := range 6 {
		rules = append(rules, Rule{Name: fmt.Sprint("R", i), Body: fmt.Sprintf("rule R%d { condition: true }", i)})
	}
	var last tea.Msg
	rep, err := Run(ctx, request(s, files, rules...), func(m tea.Msg) { last = m })
	if !errors.Is(err, context.Canceled) || rep == nil || !rep.Cancelled || len(rep.Rules) == 6 {
		t.Fatalf("%v %+v", err, rep)
	}
	if d, ok := last.(Done); !ok || !errors.Is(d.Err, context.Canceled) {
		t.Fatalf("last %#v", last)
	}
}

// TestSliceHash: the hash names the files and their sides, in order.
func TestSliceHash(t *testing.T) {
	s, _ := slice(2)
	h := s.Hash()
	if s.Hash() != h || len(h) != 64 {
		t.Fatal(h)
	}
	s.Samples[0].Mal = false
	if s.Hash() == h {
		t.Fatal("a side change kept the hash")
	}
	mal, good, b := s.Count()
	if mal != 1 || good != 3 || b != 4*64<<10 {
		t.Fatal(mal, good, b)
	}
}
