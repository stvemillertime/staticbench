package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/theme"
	"staticbench/testdata/gen"
)

// openSettled opens data through the real bus and pumps messages until
// the open settles (the funcmap and xrefs jobs included).
func openSettled(t *testing.T, data []byte) (*Session, chan tea.Msg) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSamples(context.Background(), []string{p}, Options{Theme: theme.MonoTheme()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	pumpSettled(t, s, ch)
	return s, ch
}

func pumpSettled(t *testing.T, s *Session, ch chan tea.Msg) {
	t.Helper()
	deadline := time.After(30 * time.Second)
	for first := true; first || !s.App.Settled(); first = false {
		select {
		case m := <-ch:
			s.App.Update(m)
		case <-deadline:
			t.Fatal("the open did not settle")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Go names in the shell: a stripped Go PE's functions are named from its
// pclntab, fn: finds them by name, and opening one shows its listing
// under its Go name with the pclntab boundary.
func TestGoNamesInShell(t *testing.T) {
	spec := gen.GoSpec{Version: gen.Go120, Section: ".rdata", Funcs: []gen.GoFunc{
		{Name: "_rt0_amd64_windows", Off: 0, Size: 0x10},
		{Name: "runtime.main", Off: 0x20, Size: 0x40},
		{Name: "main.main", Off: 0x80, Size: 0x30},
	}}
	data, in := gen.GoBinary(gen.PE, spec, gen.PE64)
	s, ch := openSettled(t, data)
	a := s.App
	m := a.CodeModel()
	if m == nil || m.Go == nil || len(m.Funcs) != 3 {
		t.Fatalf("model %s", m.Summary())
	}
	if !strings.Contains(m.Summary(), "Go pclntab go1.20") {
		t.Errorf("summary %q", m.Summary())
	}
	items := a.gotoItems("fn:main.main")
	if len(items) == 0 || !items[0].runnable || !strings.Contains(items[0].Title, "fn main.main") || !strings.Contains(items[0].Title, "(pclntab)") {
		t.Fatalf("fn:main.main items %+v", items)
	}
	if got := a.gotoItems("fn:runtime."); len(got) != 1 || !strings.Contains(got[0].Title, "runtime.main") {
		t.Errorf("fn:runtime. %+v", got)
	}
	drain(a, a.Run(items[0].Command, items[0].Args))
	pumpSettled(t, s, ch)
	g := disView(t, a).Function()
	if g == nil || g.Func.Start != in.TextVA+0x80 || g.Func.Label() != "main.main" || g.Func.Source.Boundary() != "pclntab" {
		t.Fatalf("function view %+v (status %q)", g, a.Status())
	}
}

// The Rust half in the shell: after the xrefs job, a stripped Rust
// ELF's functions carry the crates their panic locations name, and fn:
// finds a crate's functions.
func TestRustCratesInShell(t *testing.T) {
	data, in := gen.RustELF()
	s, _ := openSettled(t, data)
	a := s.App
	m := a.CodeModel()
	if m == nil || m.Rust == nil || m.Rust.Commit != gen.RustCommit {
		t.Fatalf("model %s", m.Summary())
	}
	for i, want := range gen.RustFuncs {
		fn, ok := m.FuncAt(in.Funcs[i])
		if !ok || fn.Crate != want {
			t.Errorf("func %d at %#x: crate %q, want %q", i, in.Funcs[i], fn.Crate, want)
		}
	}
	items := a.gotoItems("fn:serde_json::")
	if len(items) != 1 || !items[0].runnable || !strings.Contains(items[0].Title, "serde_json::sub_") {
		t.Errorf("fn:serde_json:: %+v", items)
	}
}
