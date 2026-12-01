package strs

import (
	"slices"
	"strings"
	"testing"

	"staticbench/internal/evidence"
	"staticbench/internal/theme"
)

// flossStatic is FLOSS's static child of a string strx found: its tags,
// section and structure.
func flossStatic(off int64, enc, s, tags, section, structure string) evidence.Evidence {
	e := evidence.New(evidence.StringValueKey(enc, s), "floss", s)
	m := map[string]string{}
	for k, v := range map[string]string{"tags": tags, "section": section, "structure": structure} {
		if v != "" {
			m[k] = v
		}
	}
	e.Children = []evidence.Evidence{{Kind: evidence.KindString, Source: "floss", Value: "static", Meta: m,
		Spans: []evidence.Span{{BufferID: buf, Offset: off, Length: int64(len(s)), Label: "floss " + enc}}}}
	return e
}

// flossStore is strx's strings and FLOSS's words for them: a tagged
// API name in an import table, a #common one, a #code one, a #capa one,
// a string FLOSS said nothing of, a string only FLOSS found and a Go
// string.
func flossStore() *testStore {
	st := newStore()
	st.add(false, str(0x10, ascii, "RegOpenKeyExA"), str(0x20, ascii, "common words"), str(0x30, ascii, "code bytes"),
		str(0x40, ascii, "capa says so"), str(0x50, ascii, "strx alone"))
	only := evidence.New(evidence.StringValueKey(ascii, "floss alone"), "floss", "floss alone")
	only.Meta = map[string]string{"type": "static", "encoding": ascii, "source": "floss"}
	only.Spans = []evidence.Span{{BufferID: buf, Offset: 0x60, Length: 11}}
	only.Children = flossStatic(0x60, ascii, "floss alone", "", ".rdata", "").Children
	gostr := str(0x70, utf8s, "main.main")
	gostr.Meta["language"] = "go"
	st.add(true,
		flossStatic(0x10, ascii, "RegOpenKeyExA", "#common #winapi", ".idata", "import table"),
		flossStatic(0x20, ascii, "common words", "#common", ".rdata", ""),
		flossStatic(0x30, ascii, "code bytes", "#code", ".text", ""),
		flossStatic(0x40, ascii, "capa says so", "#capa #common", ".rdata", ""),
		only, gostr)
	return st
}

func TestFLOSSChips(t *testing.T) {
	st := flossStore()
	v := New(st.get, 1<<12, false)
	all := []int64{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70}
	if got := offsets(v); !slices.Equal(got, all) {
		t.Fatalf("rows %v", got)
	}
	if !v.HasFLOSS() || !slices.Equal(v.words.tags, []string{"#capa", "#code", "#common", "#winapi"}) ||
		!slices.Equal(v.words.sections, []string{".idata", ".rdata", ".text"}) || !slices.Equal(v.words.structure, []string{"import table"}) {
		t.Fatalf("vocab %+v", v.words)
	}
	step := func(chip string, n int, want ...int64) {
		t.Helper()
		if !v.StepFLOSS(chip, n) {
			t.Fatalf("%s: no FLOSS", chip)
		}
		if got := offsets(v); !slices.Equal(got, want) {
			t.Errorf("%s → %s: %#x, want %#x", chip, v.flossChipText(chip), got, want)
		}
	}
	// The sources in the ledger's order, then what one alone found, then
	// by how many found a string.
	step(ChipSource, 1, 0x10, 0x20, 0x30, 0x40, 0x50, 0x70) // strx
	step(ChipSource, 1, 0x10, 0x20, 0x30, 0x40, 0x60)       // floss
	step(ChipSource, 1, 0x50, 0x70)                         // only strx
	step(ChipSource, 1, 0x60)                               // only floss
	step(ChipSource, 1, 0x10, 0x20, 0x30, 0x40)             // 2+ sources
	step(ChipSource, 1, 0x50, 0x60, 0x70)                   // 1 source
	step(ChipSource, 1, all...)
	if got := v.words.sourceChoices(); !slices.Equal(got, []string{"", "strx", "floss", "only strx", "only floss", "2+ sources", "1 source"}) {
		t.Errorf("source choices %q", got)
	}
	// FLOSS's rules hide #code; a string FLOSS said nothing of goes.
	step(ChipTags, 1, 0x10, 0x20, 0x40, 0x60)
	// interesting: no noisy tag, unless highlighted.
	step(ChipTags, 1, 0x40, 0x60)
	step(ChipTags, 1, 0x40)                // #capa
	step(ChipTags, 2, 0x10, 0x20, 0x40)    // #common
	step(ChipTags, -5, all...)             // back to all
	step(ChipSection, 2, 0x20, 0x40, 0x60) // .rdata
	step(ChipSection, -2, all...)
	step(ChipStructure, 1, 0x10)
	if got := v.flossChipText(ChipStructure); got != "structure: import table" {
		t.Errorf("chip %q", got)
	}
	step(ChipStructure, 1, all...)
	if v.StepFLOSS("nonsense", 1) {
		t.Error("an unknown chip stepped")
	}
}

// Without FLOSS's words the chips are not drawn and do not step.
func TestFLOSSChipsAbsent(t *testing.T) {
	st := newStore()
	st.add(true, str(0x10, ascii, "plain"))
	v := New(st.get, 1<<12, false)
	if v.StepFLOSS(ChipTags, 1) || v.HasFLOSS() {
		t.Error("FLOSS chips without FLOSS")
	}
	if frame := strings.Join(render(v, 140, 5), "\n"); strings.Contains(frame, "tags") || strings.Contains(frame, "source:") {
		t.Errorf("FLOSS chips drawn:\n%s", frame)
	}
}

// The tags column is drawn from tagCols, highlighted tags first; under
// it the column is gone. The kind column says go for a Go string.
func TestFLOSSTagsColumn(t *testing.T) {
	st := flossStore()
	v := New(st.get, 1<<12, false)
	wide := render(v, 140, 10)
	if !strings.Contains(wide[0], "source: all") || !strings.Contains(wide[0], "tags: all") ||
		!strings.Contains(wide[0], "section: all") || !strings.Contains(wide[0], "structure: all") {
		t.Errorf("chips %q", wide[0])
	}
	if !strings.Contains(wide[1], "tags") {
		t.Errorf("heading %q", wide[1])
	}
	row := func(lines []string, s string) string {
		for _, l := range lines {
			if strings.Contains(l, `"`+strings.ReplaceAll(s, " ", theme.SpaceDot)+`"`) { // a space is a dot
				return l
			}
		}
		t.Fatalf("no row %q in\n%s", s, strings.Join(lines, "\n"))
		return ""
	}
	if r := row(wide, "RegOpenKeyExA"); !strings.Contains(r, "#winapi #common") {
		t.Errorf("tags row %q", r)
	}
	if r := row(wide, "capa says so"); !strings.Contains(r, "#capa #common") {
		t.Errorf("highlight first %q", r)
	}
	if r := row(wide, "strx alone"); !strings.Contains(r, "—  ") {
		t.Errorf("untagged row %q", r)
	}
	if r := row(wide, "main.main"); !strings.Contains(r, " go ") {
		t.Errorf("go mark %q", r)
	}
	narrow := render(v, 90, 10)
	if strings.Contains(narrow[1], "tags") || strings.Contains(row(narrow, "RegOpenKeyExA"), "#winapi") {
		t.Errorf("tags column under tagCols:\n%s", strings.Join(narrow, "\n"))
	}
}

// FLOSS judges each occurrence by its own tags: a string #common at one
// offset and untagged at another is interesting, and dim under the
// floss rules only when every occurrence is muted.
func TestFLOSSPerOccurrence(t *testing.T) {
	st := newStore()
	st.add(false, str(0x10, ascii, "twice here"), str(0x30, ascii, "always common"))
	twice := flossStatic(0x10, ascii, "twice here", "#common", ".rdata", "")
	twice.Children = append(twice.Children, flossStatic(0x20, ascii, "twice here", "", ".text", "").Children...)
	st.add(true, twice, flossStatic(0x30, ascii, "always common", "#common", ".rdata", ""))
	v := New(st.get, 1<<12, false)
	v.StepFLOSS(ChipTags, 2) // interesting
	if got := offsets(v); !slices.Equal(got, []int64{0x10}) {
		t.Errorf("interesting %#x", got)
	}
	v.StepFLOSS(ChipTags, -1) // floss
	if v.muted(v.ent(v.rows[0])) || !v.muted(v.ent(v.rows[1])) {
		t.Error("muted rows")
	}
}
