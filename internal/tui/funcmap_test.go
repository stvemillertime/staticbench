package tui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/code"
	"staticbench/internal/theme"
	"staticbench/testdata/gen"
)

// The funcmap job: opening a sample runs the structure
// job, which starts the funcmap job off the UI goroutine; its model lands
// on the sample's tab, and the open does not settle before it.
func TestFuncMapJob(t *testing.T) {
	text := gen.Section(".text", gen.Code(1024, 5))
	fns := gen.Functions(gen.Func{Off: 0, Size: 0x40}, gen.Func{Off: 0x40, Size: 0x40, Handler: 0x200}, gen.Func{Off: 0x100, Size: 0x20, Chain: 1})
	for _, c := range []struct {
		name  string
		data  []byte
		src   code.Source
		funcs int
	}{
		{"pe64", gen.PE(gen.PE64, text, fns, gen.TLSCallbacks(0x300)), code.SrcPdata, 2},
		{"elf64", gen.ELF(gen.ELF64, text, fns, gen.PLT("puts")), code.SrcFDE, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "sample.bin")
			if err := os.WriteFile(p, c.data, 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := OpenSamples(context.Background(), []string{p}, Options{Theme: theme.MonoTheme()})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			ch := make(chan tea.Msg, 1024)
			s.Bus.Attach(chanSender(ch))
			deadline := time.After(30 * time.Second)
			for !s.App.Settled() {
				select {
				case m := <-ch:
					s.App.Update(m)
				case <-deadline:
					t.Fatal("the open did not settle")
				}
			}
			m := s.App.CodeModel()
			if m == nil {
				t.Fatalf("settled without a code model (err %v)", s.App.codeErr)
			}
			if len(m.Funcs) != c.funcs || len(m.Seeds) == 0 || m.Funcs[0].Source&c.src == 0 {
				t.Errorf("model: %s, funcs %+v", m.Summary(), m.Funcs)
			}
		})
	}
}
