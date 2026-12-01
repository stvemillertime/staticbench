package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"staticbench/internal/config"
	"staticbench/internal/llm"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/theme"
)

// blockingAgent answers nothing until its context ends: a turn in
// flight, being answered, when its tab closes.
type blockingAgent struct {
	once    sync.Once
	started chan struct{}
	ended   chan error
}

func (b *blockingAgent) Name() string  { return "claude" }
func (b *blockingAgent) Model() string { return "default" }
func (b *blockingAgent) Complete(ctx context.Context, _ *llm.Request) (*llm.Response, error) {
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	b.ended <- ctx.Err()
	return nil, ctx.Err()
}

// TestTabCloseLeaks (ADR 0001): two tabs open through
// the real bus; the first asks the agent, and while the turn is being
// answered its tab closes. The turn's context ends, the tab's jobs all
// return, and goleak finds nothing of the tab's left running while the
// session goes on; after the session closes, nothing of it is left.
func TestTabCloseLeaks(t *testing.T) {
	before := goleak.IgnoreCurrent()
	eng := testEngines(t, `rule SB_Fixture { strings: $a = "GetProcAddress" condition: is_pe and $a }`)
	dir := t.TempDir()
	one, two := fixtureSample(), fixtureSample()
	two = append(two, 0x5a) // another sample, another sha256
	p1, p2 := filepath.Join(dir, "one.dll"), filepath.Join(dir, "two.dll")
	for p, b := range map[string][]byte{p1: one, p2: two} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ag := &blockingAgent{started: make(chan struct{}), ended: make(chan error, 1)}
	home := config.PathsFor(t.TempDir())
	s, err := OpenSamples(context.Background(), []string{p1, p2}, Options{Theme: theme.MonoTheme(), Engines: eng,
		Settings: SettingsOptions{Home: home, SweepEvery: -1, LLM: config.LLMConfig{Agent: "claude"},
			Agent: func(agentcli.Config) (llm.Provider, error) { return ag, nil }}})
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	a := s.App
	a.Update(tea.WindowSizeMsg{Width: 160, Height: 48})
	pumpSettled(t, s, ch)
	settled := goleak.IgnoreCurrent() // the session's own: the bus, the scheduler, the resolver

	press := func(k string) {
		_, c := a.Update(keyMsg(k))
		drain(a, c)
	}
	press("2")
	press("Q") // shows what goes out and waits for q s
	press("q")
	press("s") // the turn, as a bus job
	if a.ask.run == nil {
		t.Fatalf("q s started no turn (status %q)", a.Status())
	}
	tab := a.sampleTab
	deadline := time.After(10 * time.Second)
	for waiting := true; waiting; {
		select {
		case <-ag.started:
			waiting = false
		case m := <-ch:
			a.Update(m)
		case <-deadline:
			t.Fatal("the turn was never sent")
		}
	}

	a.cmdTabClose(Args{})
	select {
	case err := <-ag.ended:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the turn ended with %v, not the tab's cancel", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the tab did not stop its turn")
	}
	jobs := make(chan struct{})
	go func() { tab.tabJobs.Wait(); close(jobs) }()
	select {
	case <-jobs:
	case <-time.After(5 * time.Second):
		t.Fatal("the closed tab's jobs did not return")
	}
	if err := goleak.Find(settled); err != nil {
		t.Errorf("the closed tab left goroutines running: %v", err)
	}
	if len(a.samples) != 1 || a.samples[0].path != p2 {
		t.Errorf("open tabs after the close: %d", len(a.samples))
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	<-s.Bus.Stopped()
	// The engines' index is the test's, closed by its Cleanup.
	goleak.VerifyNone(t, before, goleak.IgnoreTopFunction("database/sql.(*DB).connectionOpener"))
}
