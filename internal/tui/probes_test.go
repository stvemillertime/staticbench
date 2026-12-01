package tui

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/bus"
	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/chaff"
	"staticbench/internal/evidence"
	"staticbench/internal/probe"
	"staticbench/internal/theme"
)

// fakeProber records what the App asks of the probes.
type fakeProber struct {
	mu      sync.Mutex
	wants   []probe.Spec
	started bool
	holds   int
	closed  bool
}

func (f *fakeProber) Start(context.Context, func(tea.Msg)) {
	f.mu.Lock()
	f.started = true
	f.mu.Unlock()
}
func (f *fakeProber) Want(s probe.Spec) { f.mu.Lock(); f.wants = append(f.wants, s); f.mu.Unlock() }
func (f *fakeProber) Close()            { f.mu.Lock(); f.closed = true; f.mu.Unlock() }
func (f *fakeProber) Hold() func() {
	f.mu.Lock()
	f.holds++
	f.mu.Unlock()
	return func() { f.mu.Lock(); f.holds--; f.mu.Unlock() }
}

func (f *fakeProber) specs() []probe.Spec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]probe.Spec(nil), f.wants...)
}

// TestCartProbes: a case with a string, a short hex selection and a blob
// in the cart opens; nothing is asked of the probes before the first
// paint; then each item's probe is wanted once (the blob's after its
// window is chosen off the UI goroutine). Updates become badges (the
// chaff first guess, live counts, paused, done) and a finished carousel
// probe raises the toast.
func TestCartProbes(t *testing.T) {
	data := fixtureSample()
	p := filepath.Join(t.TempDir(), "s.dll")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	id := evidence.BufferID(sha256.Sum256(data))
	st := cases.Open(filepath.Join(t.TempDir(), "cases"))
	now := time.Unix(1_700_000_000, 0)
	kase := cases.New(id, now)
	strKey := evidence.StringValueKey(evidence.EncASCII, "krnl32.dll").String()
	kase.Add(evidence.CartItem{Key: strKey}, now)                                                    // F-0001
	kase.Add(evidence.CartItem{Span: &evidence.Span{BufferID: id, Offset: 0x400, Length: 8}}, now)   // F-0002
	kase.Add(evidence.CartItem{Span: &evidence.Span{BufferID: id, Offset: 0x200, Length: 600}}, now) // F-0003
	if err := st.Save(kase, 1); err != nil {
		t.Fatal(err)
	}
	fp := &fakeProber{}
	s, err := OpenSamples(context.Background(), []string{p}, Options{Theme: theme.MonoTheme(), Cases: st, Probes: fp})
	if err != nil {
		t.Fatal(err)
	}
	a := s.App
	ch := make(chan tea.Msg, 1024)
	s.Bus.Attach(chanSender(ch))
	run := func(c tea.Cmd) {
		var walk func(tea.Cmd)
		walk = func(c tea.Cmd) {
			if c == nil {
				return
			}
			go func() {
				switch m := c().(type) {
				case nil:
				case tea.BatchMsg:
					for _, cc := range m {
						walk(cc)
					}
				default:
					ch <- m
				}
			}()
		}
		walk(c)
	}
	_, c := a.Update(tea.WindowSizeMsg{Width: 160, Height: 30})
	run(c)
	deadline := time.After(20 * time.Second)
	for !(a.Settled() && len(fp.specs()) == 3) {
		select {
		case m := <-ch:
			if _, ok := m.(firstPaintMsg); ok && len(fp.specs()) != 0 {
				t.Errorf("probes wanted before the first paint: %d", len(fp.specs()))
			}
			_, c := a.Update(m)
			run(c)
			_ = a.View()
		case <-deadline:
			t.Fatalf("probes not wanted: %d specs, items %+v", len(fp.specs()), a.CartItems())
		}
	}
	if !fp.started {
		t.Fatal("the session did not start the probes")
	}
	specs := map[string]probe.Spec{}
	for _, sp := range fp.specs() {
		specs[sp.Pattern] = sp
	}
	strSpec, ok := specs[`$p = "krnl32.dll" ascii`]
	if !ok {
		t.Fatalf("no string probe in %v", specs)
	}
	if !strings.HasSuffix(strSpec.Item, "/F-0001") || !strings.HasPrefix(id.String(), strings.TrimSuffix(strSpec.Item, "/F-0001")) {
		t.Errorf("asker %q", strSpec.Item)
	}
	if _, ok := specs["$p = "+cart.HexPattern(data[0x400:0x408])]; !ok {
		t.Errorf("no hex probe in %v", specs)
	}
	blob, _ := probe.ForBlob(data[0x200:0x200+600], "")
	if _, ok := specs[blob.Pattern]; !ok {
		t.Errorf("no blob probe in %v", specs)
	}
	// Further updates do not ask again.
	a.Update(tea.KeyPressMsg{Code: 'j', Text: "j"})
	if n := len(fp.specs()); n != 3 {
		t.Fatalf("%d wants", n)
	}

	// No status yet: queued; with a chaff verdict, the first guess.
	if b := a.CartBadge(1); b != "probe queued" {
		t.Fatalf("badge %q", b)
	}
	a.Update(bus.ChaffVerdicts{Buffer: id, Keys: []string{strKey}, Scores: []chaff.Score{{Verdict: chaff.ExactHit, Files: 412}}})
	if b := a.CartBadge(1); b != "chaff: exact (412 gw) · probe queued" {
		t.Fatalf("badge %q", b)
	}
	// Running with counts, then paused.
	a.Update(probe.Update{Status: probe.Status{Hash: strSpec.Hash, State: probe.Running, Mal: 3, Scanned: 41, Total: 100}})
	if b := a.CartBadge(1); b != "3 mal / 0 good · 41% scanned" {
		t.Fatalf("badge %q", b)
	}
	a.Update(probe.PauseMsg{Paused: true})
	if b := a.CartBadge(1); !strings.HasSuffix(b, "· paused") {
		t.Fatalf("badge %q", b)
	}
	a.Update(probe.PauseMsg{Paused: false})
	// The Cart view draws the badge at the row's right edge (in a pane
	// too narrow for that, on a row under the item).
	a.Update(tea.KeyPressMsg{Code: 'C', Text: "C"})
	if !hasLine(plain(a), "   3 mal / 0 good") {
		t.Errorf("the narrow Cart pane has no badge row:\n%s", strings.Join(plain(a), "\n"))
	}
	wideCart(t, a, 80)
	if v := a.CartView(); v == nil || v.BadgeOf(1).Text != "3 mal / 0 good · 41% scanned" {
		t.Fatal("Cart view badge")
	}
	if !hasLine(plain(a), "41% scanned") {
		t.Fatalf("badge not drawn:\n%s", strings.Join(plain(a), "\n"))
	}
	// Done: the toast.
	a.Update(probe.Update{Status: probe.Status{Hash: strSpec.Hash, State: probe.Done, Mal: 3, Scanned: 100, Total: 100}, Toast: true})
	if a.status != `F-0001 "krnl32.dll": 3 mal / 0 good` {
		t.Fatalf("toast %q", a.status)
	}
	if b := a.CartBadge(1); b != "3 mal / 0 good" {
		t.Fatalf("badge %q", b)
	}
	if st, ok := a.ProbeStatus(1); !ok || st.State != probe.Done {
		t.Fatal("ProbeStatus")
	}
	// A stored answer does not toast.
	a.status = ""
	a.Update(probe.Update{Status: probe.Status{Hash: blob.Hash, State: probe.Common, Good: 50, CommonGood: 50, Stored: true}})
	if a.status != "" || a.CartBadge(3) != "common: 50+ good (0 mal)" {
		t.Fatalf("%q %q", a.status, a.CartBadge(3))
	}
	// The wizard's hook.
	release := a.HoldProbes()
	if fp.holds != 1 {
		t.Fatal("not held")
	}
	release()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if !fp.closed {
		t.Fatal("the session did not close the probes")
	}
}

// TestNoProbes: without a Prober the cart has no badges and nothing is
// wanted.
func TestNoProbes(t *testing.T) {
	data := fixtureSample()
	a := newEvidenceApp(t, data, 98, 22, nil)
	if a.HoldProbes() == nil || a.CartBadge(1) != "" {
		t.Fatal("badge without probes")
	}
}
