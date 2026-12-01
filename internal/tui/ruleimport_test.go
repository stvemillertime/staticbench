package tui

import (
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// TestLibraryImport: g J, the [+ import…] button and the list's menu ask
// for a path; Enter imports it through the publisher, and the page's
// notes say what went where.
func TestLibraryImport(t *testing.T) {
	a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
	withCases(t, a)
	fp := &fakeProber{}
	a.probes.init(fp)
	pub := &fakePublisher{fp: fp, entries: libEntries(a.buf.ID, a.buf.ID)}
	a.publisher = pub
	pressDrain(a, "L")

	for _, term := range []string{"+ import…", "importing…", "FOLDER"} {
		if _, ok := explainTerm("Rules", term); !ok {
			t.Errorf("%q has no glossary entry", term)
		}
	}
	// The button opens the same prompt as the key.
	x, y := chipAt(t, a, "[B profile]", "[+ import…]")
	clickDrain(a, x, y, tea.MouseLeft)
	if a.wizEdit == nil || a.wizEdit.field != libImportField {
		t.Fatalf("the button opened %+v (%q)", a.wizEdit, a.Status())
	}
	pressDrain(a, "esc")
	if a.wizEdit != nil || len(pub.imports) != 0 {
		t.Fatalf("esc: %+v %v", a.wizEdit, pub.imports)
	}
	if _, ok := a.reg.Get("library.import"); !ok {
		t.Fatal("library.import is not a command: the palette cannot reach it")
	}

	pressDrain(a, "g", "J")
	if a.wizEdit == nil || a.wizEdit.field != libImportField {
		t.Fatalf("g J opened %+v (%q)", a.wizEdit, a.Status())
	}
	dir := t.TempDir()
	a.wizEdit.value = "  " + dir + "  "
	pressDrain(a, "enter")
	if len(pub.imports) != 1 || pub.imports[0].Path != filepath.Clean(dir) {
		t.Fatalf("imports %+v (%q)", pub.imports, a.Status())
	}
	if a.lib.importing {
		t.Error("still importing")
	}
	lines := plain(a)
	for _, want := range []string{"import: 1 imported into prod/src, 1 to drafts", "draft Imp_Vt: module vt is not an approved module"} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	if !strings.Contains(a.Status(), "import: 1 imported into prod/src") {
		t.Errorf("status %q", a.Status())
	}
}
