package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/bus"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

// The jobs tray: every job the bus and the engine
// scheduler run is a row of the App's job table, from its JobStarted to
// its JobDone. The tray says "N jobs ▸" while any runs; a click on it,
// ctrl+w J or the palette lists them in an overlay, each with its tab, its
// progress (a percent when the job knows its end, a count when it does
// not), its time and a Cancel. Cancel ends that job's context and no
// other's; a section of the Evidence panel whose engine was cancelled
// says so ("STRINGS · cancelled").

// jobRow is one running job.
type jobRow struct {
	id          bus.JobID
	name        string
	tab         *sampleTab // nil: the App's own work
	start       time.Time
	done, total int64
	cancel      func()
	cancelling  bool
}

// jobList is the jobs overlay.
type jobList struct {
	sel  int
	top  int
	page int
	rect layout.Rect
	// rows are the job IDs as drawn, and cancelX the columns of each
	// row's Cancel button.
	rows    []bus.JobID
	cancelX [2]int
}

func jobCommands() []Command {
	return []Command{
		{
			ID: "jobs.list", Title: "Jobs: every job running, its tab, progress and time, each with Cancel",
			Bindings: []Binding{{Keys: []string{"ctrl+w J"}, Short: "Jobs"}},
			Run:      (*App).cmdJobsList, Keep: true,
		},
		{
			ID: "jobs.cancel", Title: "Cancel a job: the one selected in the jobs list, or the newest one running",
			Bindings: []Binding{{Keys: []string{"ctrl+w x"}, Short: "Cancel job"}},
			Run:      (*App).cmdJobsCancel, Keep: true,
		},
	}
}

// jobOwner is the tab a job's owner names, if it is still open.
func (a *App) jobOwner(o any) *sampleTab {
	t, _ := o.(*sampleTab)
	if t == nil || !slices.Contains(a.allTabs(), t) {
		return nil
	}
	return t
}

func (a *App) applyJobStarted(m bus.JobStarted) {
	r := &jobRow{id: m.ID, name: m.Name, tab: a.jobOwner(m.Owner), start: a.now(), cancel: m.Cancel}
	a.jobs[m.ID] = r
	a.jobTouched(r)
}

func (a *App) applyJobProgress(m bus.JobProgress) {
	r := a.jobs[m.ID]
	if r == nil {
		return
	}
	r.done, r.total = m.Done, m.Total
	a.jobTouched(r)
}

func (a *App) applyJobDone(m bus.JobDone) {
	r := a.jobs[m.ID]
	delete(a.jobs, m.ID)
	if len(a.jobs) == 0 {
		a.jobList = nil // the last one ended
	}
	if r == nil {
		return
	}
	a.jobTouched(r)
	if r.tab != nil {
		r.tab.led.jobDone(r.name, m.Elapsed, m.Err)
	}
	// A cancelled engine run sends no Done batch: its section would wait
	// for ever. It says it was cancelled.
	if slot, ok := strings.CutPrefix(r.name, "engine "); ok && errors.Is(m.Err, context.Canceled) && r.cancelling {
		if t := a.jobOwner(r.tab); t != nil && t.ev != nil {
			t.ev.Cancel(slot)
			// The other engines wait for the first frame, which waits for
			// the strings slot's first batch: a cancelled one sends none.
			if t == a.sampleTab && firstFrameSlot(slot) {
				a.askFirstPaint()
			}
			// What waited for the slot's Done goes on without it.
			if adapters.StringSlot(slot) {
				a.startFLOSS(t)
				a.applyDetectorEvidence(t)
			}
			a.startHidden(t)
			a.derivedEvidence(t)
		}
	}
	// The re-index's own message said it was cancelled and that what it
	// scanned is kept (applyReindexed): that line stays.
	if r.cancelling && r.name != reindexJob {
		a.status = fmt.Sprintf("%s cancelled after %s", r.name, jobDur(m.Elapsed))
	}
}

// jobTouched moves the version the job's tab's Evidence panel watches.
func (a *App) jobTouched(r *jobRow) {
	if r.tab != nil {
		r.tab.jobsVer++
	}
}

// jobNote is what the section of slot says while tab t's engine job for
// it runs (evlist.Options.Job).
func (a *App) jobNote(t *sampleTab, slot string) string {
	name := "engine " + slot
	for _, r := range a.jobs {
		if r.tab == t && r.name == name {
			if r.cancelling {
				return "cancelling"
			}
			return "running" + progressText(r, " ")
		}
	}
	return ""
}

// progressText is a job's progress after sep: a percent with a known
// end, a count without one, "" before its first report.
func progressText(r *jobRow, sep string) string {
	switch {
	case r.total > 0:
		return sep + fmt.Sprintf("%d %%", min(r.done*100/r.total, 100))
	case r.done > 0:
		return sep + views.Commas(int(r.done))
	}
	return ""
}

// jobOrder is the running jobs, oldest first.
func (a *App) jobOrder() []*jobRow {
	out := make([]*jobRow, 0, len(a.jobs))
	for _, r := range a.jobs {
		out = append(out, r)
	}
	slices.SortFunc(out, func(x, y *jobRow) int { return cmp.Compare(x.id, y.id) })
	return out
}

func (a *App) cmdJobsList(Args) tea.Cmd {
	a.keys.Reset()
	a.tip = nil
	if len(a.jobs) == 0 {
		a.status = "no jobs running"
		return nil
	}
	a.jobList = &jobList{sel: len(a.jobs) - 1}
	a.status = fmt.Sprintf("%s · x or a click on Cancel ends one · Esc closes", jobsLabel(len(a.jobs)))
	return nil
}

// cmdJobsCancel cancels the job selected in the list, or with the list
// closed the newest job running.
func (a *App) cmdJobsCancel(Args) tea.Cmd {
	rows := a.jobOrder()
	if len(rows) == 0 {
		a.status = "no jobs running"
		return nil
	}
	r := rows[len(rows)-1]
	if l := a.jobList; l != nil && l.sel >= 0 && l.sel < len(rows) {
		r = rows[l.sel]
	}
	a.cancelJob(r)
	return nil
}

// cancelJob ends r's context. The row stays, "cancelling", until its
// JobDone.
func (a *App) cancelJob(r *jobRow) {
	if r == nil || r.cancelling {
		return
	}
	if r.cancel == nil {
		a.status = r.name + " cannot be cancelled"
		return
	}
	r.cancelling = true
	r.cancel()
	a.jobTouched(r)
	a.status = "cancelling " + r.name
}

func (a *App) jobsKey(m tea.KeyPressMsg) tea.Cmd {
	l := a.jobList
	n := len(a.jobs)
	switch m.String() {
	case "esc", "q":
		a.jobList = nil
	case "x", "delete", "backspace", "enter":
		return a.Run("jobs.cancel", Args{})
	case "j", "down", "ctrl+n":
		l.sel = min(l.sel+1, max(n-1, 0))
	case "k", "up", "ctrl+p":
		l.sel = max(l.sel-1, 0)
	case "g", "home":
		l.sel = 0
	case "G", "end":
		l.sel = max(n-1, 0)
	}
	return nil
}

// jobsPress cancels the job whose Cancel was clicked, selects a clicked
// row, and closes the list on a click outside it.
func (a *App) jobsPress(m tea.Mouse) tea.Cmd {
	l := a.jobList
	if !l.rect.Contains(m.X, m.Y) {
		a.jobList = nil
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	row := m.Y - l.rect.Y - 1
	if row < 0 || row >= len(l.rows) {
		return nil
	}
	l.sel = l.top + row
	if x := m.X - l.rect.X - 1; x >= l.cancelX[0] && x < l.cancelX[1] {
		return a.Run(mouseCommand(Click, TargetJobCancel), Args{})
	}
	return nil
}

func jobsLabel(n int) string {
	if n == 1 {
		return "1 job"
	}
	return fmt.Sprintf("%d jobs", n)
}

// jobTabLabel is the tab column of a row.
func (a *App) jobTabLabel(r *jobRow) string {
	if r.tab == nil {
		return "app"
	}
	return a.tabName(r.tab)
}

// jobCells are a row's columns: the job, its tab, its progress, its time.
func (a *App) jobCells(r *jobRow) [4]string {
	prog := strings.TrimSpace(progressText(r, ""))
	if r.cancelling {
		prog = "cancelling"
	} else if prog == "" {
		prog = "running"
	}
	return [4]string{r.name, a.jobTabLabel(r), prog, jobDur(a.now().Sub(r.start))}
}

const jobCancel = "[Cancel]"

// jobsLayer draws the list centred.
func (a *App) jobsLayer() *layer {
	l := a.jobList
	rows := a.jobOrder()
	n := len(rows)
	w := min(a.w-2, 110)
	inner := w - 2
	l.page = max(min(n, a.h-4), 1)
	l.sel = min(max(l.sel, 0), max(n-1, 0))
	if l.sel < l.top {
		l.top = l.sel
	} else if l.sel >= l.top+l.page {
		l.top = l.sel - l.page + 1
	}
	l.top = min(max(l.top, 0), max(n-l.page, 0))
	x, y := (a.w-w)/2, max((a.h-l.page-2)/2, 0)
	l.rect = layout.Rect{X: x, Y: y, W: w, H: l.page + 2}

	cells := make([][4]string, 0, l.page)
	l.rows = l.rows[:0]
	var cw [4]int
	for i := l.top; i < min(l.top+l.page, n); i++ {
		c := a.jobCells(rows[i])
		cells = append(cells, c)
		l.rows = append(l.rows, rows[i].id)
		for k := range cw {
			cw[k] = max(cw[k], ansi.StringWidth(c[k]))
		}
	}
	cw[0], cw[1] = min(cw[0], 28), min(cw[1], 36)
	tk := a.tk
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }
	var b strings.Builder
	b.WriteString(a.boxTop(" Jobs · "+jobsLabel(n)+" ", " x or Cancel ends one · Esc closes ", inner))
	for r := range l.page {
		line, role := "", theme.Text
		btn := ""
		if r < len(cells) {
			i, c := l.top+r, cells[r]
			line = fmt.Sprintf(" %-*s  %-*s  %*s  %*s  ", cw[0], ansi.Truncate(c[0], cw[0], "…"),
				cw[1], ansi.Truncate(c[1], cw[1], "…"), cw[2], c[2], cw[3], c[3])
			l.cancelX = [2]int{ansi.StringWidth(line), ansi.StringWidth(line) + len(jobCancel)}
			if !rows[i].cancelling {
				btn = jobCancel
			}
			if i == l.sel {
				role = theme.Cursor
			}
		}
		room := max(inner-ansi.StringWidth(line), 0)
		btn = ansi.Truncate(btn, room, "")
		pad := strings.Repeat(" ", max(room-ansi.StringWidth(btn), 0))
		b.WriteString("\n" + border("│") + tk.RenderEsc(role, ansi.Truncate(line, inner, "…")) +
			tk.Render(theme.Button, btn) + tk.Render(role, pad) + border("│"))
	}
	foot := " j/k move "
	if n > l.page {
		foot = fmt.Sprintf(" j/k move · %d–%d of %d ", l.top+1, min(l.top+l.page, n), n)
	}
	b.WriteString("\n" + a.boxBottom(foot, inner))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(20).ID("jobs")
}

// JobsList reports whether the jobs list is showing, with its rows as
// drawn and the selected row (tests).
func (a *App) JobsList() (bool, []string, int) {
	l := a.jobList
	if l == nil {
		return false, nil, 0
	}
	var out []string
	for _, r := range a.jobOrder() {
		c := a.jobCells(r)
		out = append(out, strings.Join(c[:], " "))
	}
	return true, out, l.sel
}

// jobsButton is the tray's jobs entry, "" when nothing runs.
func (a *App) jobsButton() string {
	if len(a.jobs) == 0 {
		return ""
	}
	return jobsLabel(len(a.jobs)) + " ▸"
}

// jobDur is a job's time as the list shows it: "0.4 s", "12 s", "3 m 05 s".
func jobDur(d time.Duration) string {
	switch {
	case d < 10*time.Second:
		return fmt.Sprintf("%.1f s", d.Seconds())
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return fmt.Sprintf("%d m %02d s", int(d.Minutes()), int(d.Seconds())%60)
}
