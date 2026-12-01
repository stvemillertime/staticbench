package tui

import (
	"context"
	"errors"
	"fmt"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/publish"
	"staticbench/internal/publish/entry"
	"staticbench/internal/ruleprof"
	"staticbench/internal/termsafe"
)

// Rule profiles in the Library. B (the header's
// [B profile] button, the Library's context menus, the palette) times
// every published rule alone over the profile slice, as `staticbench
// rule profile` does: a bus job ("rule profile" in the jobs tray) with
// the probes held, so their scans do not share the CPU with the timing.
// B again, [B cancel] or the tray's Cancel stops it; the rules timed by
// then are kept. The Library's time column shows each rule's last time
// once the library reloads.

// libProf is a profile of every published rule in flight.
type libProf struct {
	id      uint64
	cancel  context.CancelFunc
	release func()
	line    string
}

func (a *App) cmdLibraryProfile(args Args) tea.Cmd {
	if _, ok := a.libTarget(args); !ok {
		return nil
	}
	if a.lib.prof != nil {
		a.lib.prof.cancel()
		a.status = "cancelling the profile: the rules timed so far are kept…"
		return nil
	}
	if a.publisher == nil {
		a.status = "no staticbench home: there is no prod rule set to profile"
		return nil
	}
	id := publish.NewID()
	ctx, cancel := context.WithCancel(context.Background())
	a.lib.prof = &libProf{id: id, cancel: cancel, release: a.HoldProbes(), line: "profiling…"}
	a.lib.confirm = ""
	a.lib.ver++
	pub := a.publisher
	req := publish.ProfileRequest{ID: id}
	a.status = fmt.Sprintf("timing each published rule alone over %d malware + %d goodware files (B cancels)", ruleprof.DefaultPerSide, ruleprof.DefaultPerSide)
	if a.bus != nil {
		a.bus.Go(a.jobCtx(), "rule profile", func(bctx context.Context, send func(tea.Msg)) error {
			jctx, stop := context.WithCancel(bctx)
			defer stop()
			defer context.AfterFunc(ctx, stop)()
			_, err := pub.Profile(jctx, req, send)
			return err
		})
		return nil
	}
	return func() tea.Msg {
		var b pubBatch
		_, _ = pub.Profile(ctx, req, func(m tea.Msg) { b.msgs = append(b.msgs, m) })
		return b
	}
}

// libProfMsg applies a ruleprof message of the Library's profile (one of
// another profile is dropped).
func (a *App) libProfMsg(msg tea.Msg) {
	lp := a.lib.prof
	if lp == nil {
		return
	}
	switch m := msg.(type) {
	case ruleprof.Progress:
		if m.ID != lp.id {
			return
		}
		lp.line = fmt.Sprintf("profiling %d/%d", m.Done, m.Total)
		a.lib.ver++
	case ruleprof.Done:
		if m.ID != lp.id {
			return
		}
		a.lib.prof = nil
		lp.release()
		lp.cancel()
		a.lib.ver++
		a.status = profileLine(m)
		a.lib.loaded = false
		a.loadLibrary()
	}
}

// profileLine is the status line a profile ends with.
func profileLine(m ruleprof.Done) string {
	rep := m.Report
	switch {
	case errors.Is(m.Err, context.Canceled) && rep != nil:
		return fmt.Sprintf("profile cancelled: %d rules timed and kept, the rest keep their last time", timedRules(rep))
	case errors.Is(m.Err, context.Canceled):
		return "profile cancelled: the times are unchanged"
	case m.Err != nil:
		return "profile: " + termsafe.Line(m.Err.Error())
	case rep == nil:
		return "profile: nothing was timed"
	}
	mal, good, _ := rep.Slice.Count()
	s := fmt.Sprintf("profiled %d rules over %d malware + %d goodware files in %s (baseline %s)", timedRules(rep), mal, good,
		entry.ShortDur(rep.Elapsed), entry.ShortDur(rep.Baseline))
	if n := timedRules(rep); n > 0 {
		r := rep.Rules[0]
		s += fmt.Sprintf(" · slowest %s, %s of its own", termsafe.Line(r.Rule), entry.ShortDur(r.Own))
	}
	if n := len(rep.Rules) - timedRules(rep); n > 0 {
		s += fmt.Sprintf(" · %d did not compile alone", n)
	}
	return s
}

func timedRules(rep *ruleprof.Report) int {
	n := 0
	for _, r := range rep.Rules {
		if r.Err == "" {
			n++
		}
	}
	return n
}
