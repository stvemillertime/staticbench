package tui

import (
	"context"
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/session"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/inspect"
)

// Goodware by folder: how many of a key's goodware
// files are in each top-level folder of the goodware corpus (w11-vm,
// linux, …: an OS each in the layout it was made for, but they are
// whatever the corpus's folders are), out of the folder's own goodware.
// A goodware corpus with one folder, or none, has no split to show:
// nothing is drawn for it, and nothing until the folders are known
// (goodOSCtl.shown). Shown in the Inspector
// under the counts of the selected evidence, and in the hover box of a
// goodware count ("12g") in the Evidence panel and Structures. Both are
// answered from the index off the UI goroutine (index.DB.GoodByOS, about
// 15-90 ms for a key at the posting cap), once per key and generation,
// and the folders' totals once per generation (GoodOSTotals, about 0.7 s
// on the real index): the hover itself does no I/O, it shows what the
// cache has and asks for the rest.

// goodOSLookup is the index's split (*index.DB has it).
type goodOSLookup interface {
	GoodByOS(ctx context.Context, key string) ([]evidence.OSCount, error)
	GoodOSTotals(ctx context.Context) ([]evidence.OSCount, error)
}

// goodOSState is one key's split at one generation.
type goodOSState struct {
	gen   int64
	split []evidence.OSCount
	err   error
	done  bool
}

// goodOSCtl is the App's cache of splits and folder totals. Keys are the
// index's, so one cache serves every tab.
type goodOSCtl struct {
	keys map[string]goodOSState
	// tot are the folders' totals at totGen; totAsked says a query for
	// totGen is out.
	tot      []evidence.OSCount
	totGen   int64
	totAsked bool
	totDone  bool
	// totKnown says tot was answered at some generation: the folders of
	// the generation before stand in while the new ones are counted.
	totKnown bool
	ver      uint64 // moves with every answer (the Inspector's rebuild check)
}

// Messages of the split.
type (
	goodOSMsg struct {
		Key   string
		Gen   int64
		Split []evidence.OSCount
		Err   error
	}
	goodOSTotalsMsg struct {
		Gen int64
		Tot []evidence.OSCount
		Err error
	}
)

// wantsGoodOS reports whether p has goodware files the index can split:
// resolved, some goodware, and not common (a common key keeps no files).
func wantsGoodOS(p *evidence.Prevalence) bool {
	return p != nil && p.GoodFiles > 0 && !p.Common
}

// shown reports whether a split is drawn at all: the goodware is in more
// than one folder. Until the folders have been counted once it is not
// (a corpus with no folders never sees the section come and go); if the
// count failed, the split is drawn without its totals.
func (c *goodOSCtl) shown() bool {
	if c.totKnown {
		return views.OSSplits(c.tot)
	}
	return c.totDone
}

// askGoodTotals queues the folder totals unless the cache has them, or a
// query for them is out, at this generation.
func (a *App) askGoodTotals() {
	rt := a.eng
	if rt == nil || rt.goodOS == nil {
		return
	}
	c := &a.gos
	db, ctx, gen := rt.goodOS, rt.ctx, a.gen
	if c.totAsked && c.totGen == gen {
		return
	}
	c.totAsked, c.totGen, c.totDone = true, gen, false
	a.queued = append(a.queued, func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		tot, err := db.GoodOSTotals(ctx)
		return goodOSTotalsMsg{Gen: gen, Tot: tot, Err: err}
	})
}

// askGoodOS queues the split of key (and the folder totals) unless the
// cache has them, or a query for them is out, at this generation.
func (a *App) askGoodOS(key string) {
	rt := a.eng
	if rt == nil || rt.goodOS == nil || key == "" {
		return
	}
	a.askGoodTotals()
	c := &a.gos
	if c.keys == nil {
		c.keys = map[string]goodOSState{}
	}
	db, ctx, gen := rt.goodOS, rt.ctx, a.gen
	if s, ok := c.keys[key]; ok && s.gen == gen {
		return
	}
	c.keys[key] = goodOSState{gen: gen}
	a.queued = append(a.queued, func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		split, err := db.GoodByOS(ctx, key)
		return goodOSMsg{Key: key, Gen: gen, Split: split, Err: err}
	})
}

// wantGoodOS asks for the selected evidence's split (a reconciler). A
// common key has none, but its "not kept" row is drawn only where there
// are folders, so the totals are asked for it too.
func (a *App) wantGoodOS() {
	e := a.selEntry()
	if e == nil || !session.Indexed(e.Kind) || !e.Resolved || e.Prevalence == nil || e.Prevalence.GoodFiles == 0 {
		return
	}
	if wantsGoodOS(e.Prevalence) {
		a.askGoodOS(e.Key)
		return
	}
	a.askGoodTotals()
}

func (a *App) applyGoodOS(m goodOSMsg) {
	c := &a.gos
	if s, ok := c.keys[m.Key]; ok && s.gen == m.Gen {
		c.keys[m.Key] = goodOSState{gen: m.Gen, split: m.Split, err: m.Err, done: true}
		c.ver++
		a.rehover()
	}
}

func (a *App) applyGoodOSTotals(m goodOSTotalsMsg) {
	c := &a.gos
	if m.Gen != c.totGen {
		return
	}
	if m.Err == nil {
		c.tot, c.totKnown = m.Tot, true
	}
	c.totDone = true
	c.ver++
	a.rehover()
}

// rehover redraws the hover box where it is, so an answer that came in
// while the mouse rests on a count shows.
func (a *App) rehover() {
	if t := a.tip; t != nil {
		a.hover(t.x, t.y)
	}
}

// goodOSInspect is the Inspector's split section for e.
func (a *App) goodOSInspect(e *session.Entry) inspect.GoodOS {
	if e == nil || !session.Indexed(e.Kind) || !e.Resolved || e.Prevalence == nil || e.Prevalence.GoodFiles == 0 || a.eng == nil || a.eng.goodOS == nil {
		return inspect.GoodOS{}
	}
	c := &a.gos
	if !c.shown() {
		return inspect.GoodOS{Ver: c.ver}
	}
	g := inspect.GoodOS{Ver: c.ver, Totals: c.tot}
	if e.Prevalence.Common {
		g.State = "common"
		return g
	}
	s, ok := c.keys[e.Key]
	switch {
	case !ok || !s.done:
		g.State = "loading"
	case s.err != nil:
		g.State = "error: " + s.err.Error()
	default:
		g.State, g.Split = "ready", s.split
	}
	return g
}

// goodOSTip is the hover box's line for the goodware count of key's row:
// the split, or what is missing. tok is the count as drawn ("12g").
func (a *App) goodOSTip(key, tok string) string {
	if a.eng == nil || a.eng.goodOS == nil {
		return ""
	}
	if strings.HasPrefix(tok, "0") {
		return ""
	}
	common := strings.Contains(tok, "+")
	if common {
		a.askGoodTotals()
	} else {
		a.askGoodOS(key)
	}
	switch {
	case !a.gos.shown():
		return ""
	case common:
		return "By folder: not kept, the index keeps no files for a key on more than 10,000 samples."
	}
	s := a.gos.keys[key]
	switch {
	case !s.done:
		return "By folder: counting…"
	case errors.Is(s.err, context.DeadlineExceeded):
		return "By folder: the index did not answer in time."
	case s.err != nil:
		return "By folder: " + s.err.Error()
	case len(s.split) == 0:
		return "By folder: none in a folder of the goodware corpus."
	}
	// The folder names are the corpus's own, drawn as the box draws
	// every text: escaped (the box is painted through RenderEsc).
	return "By folder: " + views.OSLine(s.split, a.gos.tot) + "."
}
