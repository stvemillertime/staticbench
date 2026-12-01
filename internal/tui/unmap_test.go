package tui

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/derive"
	"staticbench/internal/theme"
)

// twoSamples opens two fixture samples from files (mapped), with the
// engines, and settles.
func twoSamples(t *testing.T) (*Session, chan tea.Msg) {
	t.Helper()
	eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
	dir := t.TempDir()
	one, two := fixtureSample(), append(fixtureSample(), 0x5a)
	p1, p2 := filepath.Join(dir, "one.dll"), filepath.Join(dir, "two.dll")
	for p, b := range map[string][]byte{p1: one, p2: two} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := OpenSamples(context.Background(), []string{p1, p2}, Options{Theme: theme.MonoTheme(), Engines: eng,
		Settings: SettingsOptions{Home: config.PathsFor(t.TempDir()), SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	s.App.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	pumpSettled(t, s, ch)
	return s, ch
}

// readsMapping reports whether b's bytes can still be read: after the
// unmap a read faults, and buffer.Guard says so.
func readsMapping(b []byte) bool {
	var sum byte
	err := buffer.Guard(func() {
		for _, c := range b {
			sum ^= c
		}
	})
	_ = sum
	var fe *buffer.FaultError
	return !errors.As(err, &fe)
}

// TestRVPERF008ClosedTabUnmaps: closing a tab unmaps its file once its
// work is done, not at the end of the session; a derived buffer that
// aliases the mapping (a slice) keeps it mapped until it closes too
// (ADR 0001 step 5).
func TestRVPERF008ClosedTabUnmaps(t *testing.T) {
	s, ch := twoSamples(t)
	a := s.App
	first := a.samples[0]
	want := bytes.Clone(first.buf.Data[:0x40])
	d, err := derive.Slice(first.buf, 0, 0x40)
	if err != nil {
		t.Fatal(err)
	}
	der := a.addDerivedTab(first, d, nil, nil, "", true)
	pumpSettled(t, s, ch)

	a.cmdTabClose(Args{View: 1})
	pumpSettled(t, s, ch)
	if !first.buf.Closed() || first.tabJobs.Running() != 0 {
		t.Fatalf("the closed tab's handle: closed %v, work running %d", first.buf.Closed(), first.tabJobs.Running())
	}
	if !readsMapping(der.buf.Data) || !bytes.Equal(der.buf.Data, want) {
		t.Fatal("the parent's close unmapped the bytes its derived buffer still shows")
	}
	a.cmdTabClose(Args{View: tabIndex(a, der) + 1})
	pumpSettled(t, s, ch)
	if !der.buf.Closed() {
		t.Fatal("the derived tab's handle is still open")
	}
	if readsMapping(first.buf.Data) {
		t.Error("both tabs closed and the file is still mapped")
	}
	if len(a.samples) != 1 || !readsMapping(a.samples[0].buf.Data) {
		t.Error("the open tab lost its mapping")
	}
}

func tabIndex(a *App, t *sampleTab) int {
	for i, s := range a.samples {
		if s == t {
			return i
		}
	}
	return -1
}

// TestRVPERF009ExitWaitsForCommands: the exit's unmap waits for a
// command that is reading a tab's buffer, and a command that had not
// started does not start.
func TestRVPERF009ExitWaitsForCommands(t *testing.T) {
	s, _ := twoSamples(t)
	tab := s.App.samples[0]
	data := tab.buf.Data
	started, read := make(chan struct{}), make(chan bool, 1)
	slow := tabCmd(ctxOf(tab), "test", func(context.Context) tea.Msg {
		close(started)
		time.Sleep(200 * time.Millisecond)
		read <- readsMapping(data)
		return nil
	}, nil)
	ran := false
	late := tabCmd(ctxOf(tab), "test", func(context.Context) tea.Msg { ran = true; return nil }, nil)
	go slow()
	<-started
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case ok := <-read:
		if !ok {
			t.Fatal("the buffer was unmapped under a running command")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the command never finished")
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if late(); ran {
		t.Error("a command ran after its tab's buffer was unmapped")
	}
	if readsMapping(data) {
		t.Error("the session ended and the file is still mapped")
	}
}
