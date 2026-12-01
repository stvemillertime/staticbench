package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/deadline"
)

// TestTabCmdPanicEndsTheView: a tab command that panics hands its view
// the fail message, so the view does not stay "running":
// the XOR scan's state ends and the status line
// names the panic.
func TestTabCmdPanicEndsTheView(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	tab := a.sampleTab
	_ = a.cmdXorScan(Args{}) // the scan's state, without its command
	if !tab.xs.scanning || a.xor == nil || !a.xor.running {
		t.Fatal("the scan did not start")
	}
	id := tab.buf.ID
	drain(a, tabCmd(ctxOf(tab), "xor scan", func(context.Context) tea.Msg {
		var hits []int
		return hits[len(tab.buf.Data)]
	}, func(err error) tea.Msg { return xorScanMsg{parent: id, err: err} }))
	if tab.xs.scanning || a.xor != nil {
		t.Fatalf("the view still waits: scanning %v, list %v", tab.xs.scanning, a.xor)
	}
	if s := a.Status(); !strings.Contains(s, "panicked") {
		t.Fatalf("status %q", s)
	}
}

// TestTabCmdDeadline: a tab command's ctx ends at the sample's deadline
// ([limits] sample_timeout, through the App's Limit), and its message
// says so.
func TestTabCmdDeadline(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 120, 40, nil)
	a.limit.Set(100 * time.Millisecond)
	tab := a.sampleTab
	_ = a.cmdXorScan(Args{})
	id := tab.buf.ID
	start := time.Now()
	drain(a, tabCmd(ctxOf(tab), "xor scan", func(ctx context.Context) tea.Msg {
		<-ctx.Done() // a scan a hostile file made endless
		return xorScanMsg{parent: id, err: deadline.Name(ctx.Err())}
	}, nil))
	if el := time.Since(start); el > 10*time.Second {
		t.Fatalf("took %s", el)
	}
	if s := a.Status(); !strings.Contains(s, "sample deadline") || tab.xs.scanning {
		t.Fatalf("status %q, scanning %v", s, tab.xs.scanning)
	}
}

// TestOpenGate: a file whose open would pass the memory budget is held
// with a status line button; the button, ctrl+w O and the palette's Open
// anyway open it.
func TestOpenGate(t *testing.T) {
	a := newSampleApp(t, fixtureSample(), 160, 40, nil)
	a.set.ui.Limits.MemoryMB = 1 // every open is over
	dir := t.TempDir()
	p := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(p, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	tabs := a.Tabs()
	drain(a, a.openPath(p))
	if a.Tabs() != tabs || a.heldOpen == nil || !strings.Contains(a.Status(), openButton) || !strings.Contains(a.Status(), "big.bin") {
		t.Fatalf("not held: %d tabs, status %q", a.Tabs(), a.Status())
	}
	a.Render()
	if a.openBt.x1 == 0 {
		t.Fatal("no button drawn")
	}
	_, cmd := a.Update(tea.MouseClickMsg{X: a.openBt.x0 + 1, Y: a.h - 1, Button: tea.MouseLeft})
	drain(a, cmd)
	a.Update(tea.MouseReleaseMsg{X: a.openBt.x0 + 1, Y: a.h - 1, Button: tea.MouseLeft})
	if a.Tabs() != tabs+1 || a.heldOpen != nil || a.path != p {
		t.Fatalf("click did not open it: %d tabs, status %q", a.Tabs(), a.Status())
	}

	// The key: a second file is held, ctrl+w O opens it.
	q := filepath.Join(dir, "big2.bin")
	if err := os.WriteFile(q, make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	drain(a, a.openPath(q))
	if a.heldOpen == nil {
		t.Fatalf("second open not held: %q", a.Status())
	}
	pressRun(a, "ctrl+w", "O")
	if a.Tabs() != tabs+2 || a.path != q {
		t.Fatalf("ctrl+w O: %d tabs, status %q", a.Tabs(), a.Status())
	}
	// With nothing held it says what it is for.
	drain(a, a.Run("open-anyway", Args{}))
	if !strings.Contains(a.Status(), "nothing is held back") {
		t.Fatalf("status %q", a.Status())
	}
	// Under the budget nothing is held.
	a.set.ui.Limits.MemoryMB = 1 << 20
	r := filepath.Join(dir, "small.bin")
	if err := os.WriteFile(r, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	drain(a, a.openPath(r))
	if a.heldOpen != nil || a.path != r {
		t.Fatalf("small file held: %q", a.Status())
	}
}
