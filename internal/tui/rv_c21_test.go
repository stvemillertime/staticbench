package tui

import (
	"context"
	"strings"
	"testing"

	"staticbench/internal/derive/carve"
	"staticbench/internal/evidence"
	"staticbench/internal/tui/views/structure"
)

// foundApp is the detectors' fixture (it has constants) with a carted
// selection and the carver's objects: every kind of row of Structure's
// "Found in the bytes" (card C-21).
func foundApp(t *testing.T, w, h int) *App {
	t.Helper()
	a, _ := newDetectApp(t, w, h, nil)
	a.focus = PanelCenter
	pressDrain(a, "1", "v", "l", "l", "l", "l", "l", "l", "l", "c", "esc")
	a.cv.res = carve.Scan(context.Background(), a.buf.Data, a.file)
	a.refreshCarved(a.sampleTab)
	pressDrain(a, "3")
	a.structView.SelectLabel(structure.FoundLabel)
	a.structView.SelectRegion("") // no-op: keeps the found branch built
	return a
}

// TestGoldenStructureFound: Structure ends in "Found in the bytes", which
// holds the carted selection, the detectors' constants and the carved
// objects; the Evidence panel has no REGIONS section.
func TestGoldenStructureFound(t *testing.T) {
	goldenWith(t, "structure_found", func(tb testing.TB, _ []byte, w, h int, _ *clock) *App { return foundApp(t, w, h) }, func(a *App) {})
	a := foundApp(t, 160, 48)
	frame := strings.Join(plain(a), "\n")
	for _, want := range []string{"Found in the bytes (", "selection F-0001", "constant", "carved ("} {
		if !strings.Contains(frame, want) {
			t.Errorf("no %q in\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "REGIONS") || strings.Contains(frame, "regions (") {
		t.Errorf("a regions section is still drawn:\n%s", frame)
	}
	// The profile's kind filter still applies to regions, here.
	if err := a.lens(featuresLens).SetFilter("kind == string"); err != nil {
		t.Fatal(err)
	}
	if frame := strings.Join(plain(a), "\n"); strings.Contains(frame, "constant TEA") || !strings.Contains(frame, "selection F-0001") {
		t.Errorf("kind == string still lists the constants:\n%s", frame)
	}
}

// TestC21CartItemOnRegionOpensStructure: a cart item on a region, jumped to
// (Enter in the Cart), lands on its Structure row (a constant's, and a selection's
// not hashed or hashed); Back and Forward come back to the row.
func TestC21CartItemOnRegionOpensStructure(t *testing.T) {
	a := foundApp(t, 160, 48)
	var constKey string
	for _, e := range a.ev.Kind(evidence.KindRegion) {
		if strings.HasPrefix(e.Key, "region:const:") {
			constKey = e.Key
			break
		}
	}
	if constKey == "" || !a.structView.SelectRegion(constKey) {
		t.Fatalf("no constant row (%q)", constKey)
	}
	pressDrain(a, "c") // F-0002 on the constant's row
	for _, c := range []struct {
		id    evidence.CartID
		label string
	}{{1, "selection F-0001"}, {2, "constant"}} {
		pressDrain(a, "1")
		drain(a, a.Run("jump.to", Args{Item: c.id}))
		if got := a.CenterView().Name(); got != "Structures" || !strings.HasPrefix(a.structView.CursorLabel(), c.label) {
			t.Errorf("%s: %s, on %q (%q)", c.id, got, a.structView.CursorLabel(), a.status)
		}
	}
	// History: back to Hex, forward to the constant's row.
	pressDrain(a, "ctrl+o")
	if got := a.CenterView().Name(); got != "Hex" {
		t.Errorf("back: %s", got)
	}
	a.structView.Top()
	pressDrain(a, "ctrl+i")
	if got := a.CenterView().Name(); got != "Structures" || !strings.HasPrefix(a.structView.CursorLabel(), "constant") {
		t.Errorf("forward: %s on %q", got, a.structView.CursorLabel())
	}
	// ev: lands there too.
	a.structView.Top()
	a.selectEvidence(constKey)
	if !strings.HasPrefix(a.structView.CursorLabel(), "constant") {
		t.Errorf("ev: on %q", a.structView.CursorLabel())
	}
}
