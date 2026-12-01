package wizard

import (
	"testing"

	"staticbench/internal/index"
	"staticbench/internal/scan"
)

// TestCorpusLabel: TP and FP rows name the file's corpus, not the phase
// that scanned it. A file in both corpora is scanned once, in the malware
// phase, and reads "both" in either list (it read "malw" in FP FILES).
func TestCorpusLabel(t *testing.T) {
	tg := func(mal, good bool, ph scan.Phase) scan.Target {
		return scan.Target{ScanTarget: index.ScanTarget{Mal: mal, Good: good}, Phase: ph}
	}
	for _, c := range []struct {
		t    scan.Target
		kind string
		want string
	}{
		{tg(true, false, scan.PhaseMal), HitTP, "malw"},
		{tg(false, true, scan.PhaseGood), HitFP, "good"},
		{tg(true, true, scan.PhaseMal), HitFP, "both"},
		{tg(true, true, scan.PhaseMal), HitTP, "both"},
		{tg(false, false, scan.PhaseOther), HitNear, "othe"},
	} {
		if got := corpusLabel(c.t, c.kind); got != c.want {
			t.Errorf("%+v %s: %q, want %q", c.t.ScanTarget, c.kind, got, c.want)
		}
	}
}
