package tui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/archtest"
	"staticbench/internal/evidence"
	"staticbench/internal/theme"
)

// TestRVCONC002TabCloseStopsAgent:
// closing a tab while its agent turn is being sent stops the turn, so
// nothing is sent (and paid for) whose answer has nowhere to go.
func TestRVCONC002TabCloseStopsAgent(t *testing.T) {
	fake := agentFake(func() (evidence.Span, bool) { return evidence.Span{}, false })
	a, _ := agentApp(t, 160, 48, fake)
	pressDrain(a, "2", "Q") // shows what goes out and waits for q s
	_, c := a.Update(keyMsg("q"))
	drain(a, c)
	_, send := a.Update(keyMsg("s")) // the turn, not run yet
	if a.ask.run == nil {
		t.Fatalf("q s started no turn (status %q)", a.Status())
	}
	a.cmdTabClose(Args{})
	drain(a, send)
	if n := len(fake.Requests()); n != 0 {
		t.Errorf("the closed tab's turn was sent: %d requests", n)
	}
}

// TestSessionCloseLeaks: opening a sample with the engines and closing
// the Session leaves no goroutine of its own running (the bus, the
// scheduler's workers, the resolver and every job end).
func TestSessionCloseLeaks(t *testing.T) {
	eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, fixtureSample(), 0o600); err != nil {
		t.Fatal(err)
	}
	check := archtest.Leaks(t)
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng})
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	st := s.App.Evidence()
	pump(t, s.App, ch, func() bool {
		es, ok := st.Status("yara-x")
		return ok && es.Done
	})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	<-s.Bus.Stopped()
	check(2 * time.Second)
}
