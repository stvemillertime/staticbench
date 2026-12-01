package tui

import (
	"context"
	"fmt"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/session"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/inspect"
	"staticbench/internal/tui/views/pivot"
)

// Time pivots. A timestamp pivots three ways: to the
// samples with that exact second in any timestamp field, to those with
// any time within a day of it, and (as every feature does) to those
// with the same month in the same field. p on a timestamp opens a pick
// of the three; each is a command of its own too, in the row's menu and
// the palette, and the Inspector shows the three counts. The first two
// are pivot terms (time:<unix>, time:<unix>±86400) in the tab's pivot
// key, so & and | combine them with evidence like any other pivot.

// timeLookup is the index's time queries (*index.DB has them).
type timeLookup interface {
	PivotTime(ctx context.Context, at, window int64, opts index.PivotOptions) (index.PivotResult, error)
	TimeCounts(ctx context.Context, at int64) (index.TimeCounts, error)
}

// timeCountState is one time's counts at one index generation.
type timeCountState struct {
	gen  int64
	res  index.TimeCounts
	err  error
	done bool
}

// timeCountsMsg is a TimeCounts query's answer.
type timeCountsMsg struct {
	At  int64
	Gen int64
	Res index.TimeCounts
	Err error
}

// entryTime is the time a pivot on e takes: the first exact value of a
// timestamp feature.
func entryTime(e *session.Entry) (int64, bool) {
	if e == nil {
		return 0, false
	}
	ts := e.Times()
	if len(ts) == 0 {
		return 0, false
	}
	return ts[0], true
}

// timeHere reports whether the row under panel id's cursor is a
// timestamp: its menu has the three pivots in place of the one.
func timeHere(a *App, id layout.ID) bool {
	a.followCursor(id)
	_, ok := entryTime(a.selEntry())
	return ok
}

// canTimeHere is the two time pivots' check of the row: it is a
// timestamp, the index answers time queries, and the time is one.
func canTimeHere(a *App, id layout.ID) (bool, string) {
	a.followCursor(id)
	return a.canPivotTimeOf(a.selEntry())
}

func (a *App) canPivotTimeOf(e *session.Entry) (bool, string) {
	at, ok := entryTime(e)
	switch {
	case a.pivotDB == nil:
		return false, "no corpus index to pivot in"
	case !ok:
		return false, "this is not a timestamp: put the cursor on one (pe.timestamp, a signature's time) in Evidence or Structure"
	}
	if _, ok := a.pivotDB.(timeLookup); !ok {
		return false, "this index has no exact times"
	}
	if junk, why := evidence.JunkTime(at); junk {
		return false, "never pivoted on: " + why
	}
	return true, ""
}

// canPivotTime is pivot.time's own check: a sample and an index.
func canPivotTime(a *App, _ Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case a.pivotDB == nil:
		return false, "no index: pivots need staticbench corpus analyze"
	}
	return true, ""
}

// timePivotMenu is the pick p opens on a timestamp.
var timePivotMenu = []menuSpec{
	{Title: "This exact second, in any field", Command: "pivot.time", Args: Args{Name: "exact"}, Key: "=", Can: canTimeHere},
	{Title: "Within 24 hours of it, in any field", Command: "pivot.time", Args: Args{Name: "day"}, Key: "~", Can: canTimeHere},
	{Title: "The same month, in this field", Command: "pivot.open", Args: Args{Name: "month"}, Can: canPivotHere},
}

// timeMenuItems are the three pivots as the menu's COMPARE group lists
// them, in place of its one Pivot item.
var timeMenuItems = []menuSpec{
	{Group: groupCompare, Title: "Pivot: this exact second, any field", Command: "pivot.time", Args: Args{Name: "exact"}, Key: "=", Show: timeRowHere, Can: canTimeHere},
	{Group: groupCompare, Title: "Pivot: within 24 hours, any field", Command: "pivot.time", Args: Args{Name: "day"}, Key: "~", Show: timeRowHere, Can: canTimeHere},
	{Group: groupCompare, Title: "Pivot: same month, this field", Command: "pivot.open", Args: Args{Name: "month"}, Key: "p", Show: timeRowHere, Can: canPivotHere},
}

// timeRowHere: the COMPARE group has the three time pivots on a
// timestamp, but not on a rule of the library or in the Diff view, whose
// Pivot is the rule's and the row's key.
func timeRowHere(a *App, id layout.ID) bool {
	return notLibEntry(a, id) && notDiffView(a, id) && timeHere(a, id)
}

// pivotRowHere is the COMPARE group's one Pivot item: everywhere it is
// not those three.
func pivotRowHere(a *App, id layout.ID) bool {
	return notLibEntry(a, id) && !timeRowHere(a, id)
}

// openTimePick shows the three pivots of the timestamp at (key at) under
// panel id's cursor.
func (a *App) openTimePick(id layout.ID, at int64) {
	r, ok := a.layout.Rect(id)
	if !ok || r.Empty() {
		return
	}
	a.keys.Reset()
	a.menu = &contextMenu{title: "pivot on " + evidence.Stamp(at), head: "EVIDENCE", items: a.menuItems(id, timePivotMenu), x: r.X + 2, y: r.Y + 2}
	a.status = "pivot on " + evidence.Stamp(at) + ": the exact second, within 24 hours, or the same month"
}

// cmdPivotTime pivots on a time: Args.Key (a time term, from the palette
// or the Inspector) or the timestamp under the cursor. Name is "exact"
// or "day".
func (a *App) cmdPivotTime(args Args) tea.Cmd {
	if ok, why := canPivotTime(a, args); !ok {
		a.status = why
		return nil
	}
	window := int64(0)
	if args.Name == "day" {
		window = index.DayWindow
	}
	at, _, given := index.ParseTimeTerm(args.Key)
	if given {
		if _, w, _ := index.ParseTimeTerm(args.Key); w > 0 {
			window = w
		}
	} else {
		id := a.target(args)
		if args.Point {
			if nav, ok := a.panels[id].view().(views.Navigator); ok && !nav.MoveTo(views.Point{X: args.X, Y: args.Y}) {
				return nil
			}
		}
		a.followCursor(id)
		if ok, why := a.canPivotTimeOf(a.selEntry()); !ok {
			a.status = why
			return nil
		}
		at, _ = entryTime(a.selEntry())
	}
	if junk, why := evidence.JunkTime(at); junk {
		a.status = "never pivoted on: " + why
		return nil
	}
	if _, ok := a.pivotDB.(timeLookup); !ok {
		a.status = "this index has no exact times"
		return nil
	}
	key := index.TimeTerm(at, window)
	a.showPivot(key)
	head, _ := pivot.TimeHead(key)
	a.status = "pivot on " + head
	return nil
}

// wantTimeCounts keeps the Inspector's three counts asked for the
// selected timestamp.
func (a *App) wantTimeCounts() {
	db, ok := a.pivotDB.(timeLookup)
	if !ok {
		return
	}
	at, ok := entryTime(a.selEntry())
	if !ok {
		return
	}
	if junk, _ := evidence.JunkTime(at); junk {
		return
	}
	if st, ok := a.timeCounts[at]; ok && st.gen == a.gen {
		return
	}
	gen, ctx := a.gen, a.ctx
	a.timeCounts[at] = &timeCountState{gen: gen}
	a.queued = append(a.queued, func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		res, err := db.TimeCounts(ctx, at)
		return timeCountsMsg{At: at, Gen: gen, Res: res, Err: err}
	})
}

func (a *App) applyTimeCounts(m timeCountsMsg) {
	if st, ok := a.timeCounts[m.At]; ok && st.gen == m.Gen && !st.done {
		a.timeCounts[m.At] = &timeCountState{gen: m.Gen, res: m.Res, err: m.Err, done: true}
	}
}

// timeFacts is the Inspector's time pivots section for entry e.
func (a *App) timeFacts(e *session.Entry) inspect.TimeFacts {
	at, ok := entryTime(e)
	if !ok {
		return inspect.TimeFacts{}
	}
	f := inspect.TimeFacts{Has: true}
	if _, ok := a.pivotDB.(timeLookup); !ok {
		return f
	}
	if junk, _ := evidence.JunkTime(at); junk {
		return f // the view says why
	}
	st := a.timeCounts[at]
	switch {
	case st == nil || !st.done:
		f.State = "loading"
	case st.err != nil:
		f.State = fmt.Sprintf("time pivots: %v", st.err)
	default:
		f.State, f.Exact, f.Day, f.Common = "ready", st.res.Exact, st.res.Day, st.res.Common
	}
	return f
}
