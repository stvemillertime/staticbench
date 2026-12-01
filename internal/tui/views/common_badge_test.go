package views

import (
	"testing"

	"staticbench/internal/evidence"
)

// TestCommonBadge: a common key's counts are lower bounds, drawn with a
// "+", and an all-zero common badge is not Unique.
func TestCommonBadge(t *testing.T) {
	p := &evidence.Prevalence{MalFiles: 16800, GoodFiles: 2563, Common: true}
	if got, _, _ := Badge(p); got != "16k+m 2.6k+g" {
		t.Fatalf("Badge = %q", got)
	}
	p.MalTotal, p.GoodTotal = 50000, 40000
	if counts, totals := FullPrevalence(p); counts != "[16,800+ mal / 2,563+ good" || totals != " · 16,800+/50,000 · 2,563+/40,000]" {
		t.Fatalf("FullPrevalence = %q %q", counts, totals)
	}
	if Unique(&evidence.Prevalence{Common: true}) {
		t.Fatal("a common key drew as Unique")
	}
	p.Common = false
	if got, _, _ := Badge(p); got != "16km 2.6kg" {
		t.Fatalf("Badge (not common) = %q", got)
	}
}
