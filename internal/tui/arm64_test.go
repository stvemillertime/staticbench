package tui

import (
	"context"
	"strings"
	"testing"

	"staticbench/internal/code/funcmap"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/testdata/gen"
)

// newARM64App opens gen.XrefARM64(build) like newXrefApp.
func newARM64App(t *testing.T, build func(...gen.Option) []byte) (*App, gen.XrefARM64Info) {
	t.Helper()
	data, in := gen.XrefARM64(build)
	a := newEvidenceApp(t, data, 160, 48, nil)
	f, err := parsers.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	m, err := funcmap.Build(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	fm := funcMapMsg{ID: a.buf.ID, FuncMaps: triage.FuncMaps{Model: m}}
	a.Update(fm)
	a.Update(scanXrefs(context.Background(), fm, data, a.file))
	a.Render()
	if a.xrefs == nil {
		t.Fatalf("no xref index (err %v)", a.xrefErr)
	}
	return a, in
}

func featureKey(t *testing.T, a *App, suffix string) string {
	t.Helper()
	for _, e := range a.ev.All() {
		if e.Kind == evidence.KindFeature && strings.HasSuffix(e.Key, suffix) {
			return e.Key
		}
	}
	t.Fatalf("no feature evidence ending %s", suffix)
	return ""
}

// ARM64 in the shell, on an AArch64 ELF and a Mach-O
// arm64: the function view names what each ADRP pair, ADR and BL
// reaches; selecting the printf import lists its two callers (the slot
// load and the tail call through the stub) and the stub itself, every
// row tagged; Enter opens the caller on the reference.
func TestXrefARM64Shell(t *testing.T) {
	for _, tc := range []struct {
		name   string
		build  func(...gen.Option) []byte
		suffix string
		dlsym  string // the bl's annotation
		rows   int    // printf's xrefs: two callers and the stub's own (an ELF PLT entry also adds the slot to x16)
		end    uint64 // F0's end: .eh_frame on ELF; a Mach-O has only the entry seed, so descent ends at the ret
	}{
		{"ELF", gen.ELF, "dynsym.name=printf", "; dlsym", 4, 0x80},
		{"MachO", gen.MachO, "macho.imports=_printf", "; /usr/lib/libSystem.B.dylib!_dlsym", 3, 0x58},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, in := newARM64App(t, tc.build)
			s := textSection(t, a.file)
			a.cmdJump(Args{HasOffset: true, Offset: s.Offset + int64(in.Refs[1]-in.Text), Length: 1})
			a.focus = PanelCenter
			pressDrain(a, "g", "F")
			frame := strings.Join(plain(a), "\n")
			for _, want := range []string{`; "krnl32.dll"`, `; "second.str"`, `; u"cfgdata"`, tc.dlsym} {
				if !strings.Contains(frame, want) {
					t.Errorf("function view lacks %q:\n%s", want, frame)
				}
			}
			a.selectEvidence(featureKey(t, a, tc.suffix))
			l := a.xrefList()
			if l.State != "ready" || len(l.To) != tc.rows {
				t.Fatalf("printf xrefs %+v", l)
			}
			var rows []string
			for _, r := range l.To {
				rows = append(rows, r.Text)
				if r.Tag != "=" && r.Tag != "~" {
					t.Errorf("untagged %+v", r)
				}
			}
			joined := strings.Join(rows, ",")
			for _, want := range []string{" load", " jmp"} {
				if !strings.Contains(joined, want) {
					t.Errorf("printf rows %q lack %q", joined, want)
				}
			}
			a.focus = PanelCenter
			if !a.showXrefs(a.sampleTab).Seek() {
				t.Fatal("no xref row")
			}
			pressDrain(a, "enter")
			checkFunction(t, a, in.F0, in.F0+tc.end, in.Refs[8]+4, theme.Selection)
		})
	}
}
