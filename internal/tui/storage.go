package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/storage"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	setview "staticbench/internal/tui/views/settings"
	"staticbench/internal/usererr"
)

// Settings → STORAGE (card C-5): what each store
// of the home takes on disk, and the three things done to them that the
// command line did alone until now. Each is a job of the bus, never on
// the UI goroutine:
//
//   - measure: storage.Measure (the stores walked, index.db's pages
//     read), by itself the first time Settings opens, again on [measure
//     again], refresh, or after any of the others;
//   - compact: index.DB.Compact, `staticbench index compact`'s code: the
//     index row's [compact], Enter on it, ctrl+w C, the palette or the
//     menu. Cancellable from the jobs tray (SQLite's interrupt: the VACUUM
//     rolls back and the index is as it was). It is not started while
//     this app sweeps a corpus or indexes a rule set, and those wait for
//     it, since every write of the app queues behind it on the index's
//     one writer connection; another staticbench's write lock makes it
//     fail as locked, with nothing changed;
//   - remove a backup: index.RemoveBackup, asked first (the Library's
//     discard: the first Enter or [remove backup] arms it and says what
//     goes; the second removes it);
//   - the result cache's cap: ui.toml's cache_cap_mb, stepped by Enter
//     on its row through storage.CapSteps; the cache keeps it from then
//     on (engine.ResultCache.SetCap), and a lower cap evicts the least
//     recently used packs at once, the open tabs' kept.

// Storage is the work behind STORAGE (storage.Home).
type Storage interface {
	Measure(ctx context.Context) (storage.Report, error)
	// Compactable: an index is open, so Compact can run.
	Compactable() bool
	Compact(ctx context.Context) (before, after index.FileStats, err error)
	RemoveBackup(name string) (index.Backup, error)
	SetCacheCap(bytes int64)
	EvictCache(ctx context.Context, keep func(evidence.BufferID) bool) (engine.EvictStats, error)
}

// storState is STORAGE's part of the Settings state.
type storState struct {
	rep     storage.Report
	busy    bool      // a measure in flight
	at      time.Time // when the last one ended
	err     string
	armed   string    // the backup the next remove deletes (asked first)
	compact time.Time // a compact in flight, since then
	last    string    // what the last compact, remove or eviction did
	lastBad bool
	evict   bool   // an eviction in flight
	want    string // the row the cursor goes to when it is drawn (storageView)
	loud    bool   // the measure was asked for: its end is said in the status line
}

type (
	storMeasuredMsg struct {
		Report storage.Report
		Err    error
	}
	storCompactedMsg struct {
		Before, After index.FileStats
		Took          time.Duration
		Err           error
	}
	storRemovedMsg struct {
		Backup index.Backup
		Err    error
	}
	storEvictedMsg struct {
		Stats engine.EvictStats
		Err   error
	}
)

func storageCommands() []Command {
	return []Command{
		{
			ID: "settings.storage", Title: "Settings: measure each store's size again (index, backups, sample store, result cache, chaff)",
			Bindings: []Binding{{Keys: []string{"ctrl+w S"}, Short: "Measure storage"}},
			Run:      (*App).cmdStorageMeasure, Keep: true,
		},
		{
			ID: "settings.compact", Title: "Settings: compact index.db (VACUUM) in the background; the jobs tray cancels it",
			Bindings: []Binding{{Keys: []string{"ctrl+w C"}, Short: "Compact the index"}},
			Run:      (*App).cmdStorageCompact, Keep: true,
		},
		{
			ID: "settings.backup.remove", Title: "Settings: remove the index backup under the cursor, or the only one (asks first: run it again to delete)",
			Bindings: []Binding{{Keys: []string{"ctrl+w R"}, Short: "Remove index backup"}},
			Run:      (*App).cmdStorageRemove, Keep: true,
		},
		{
			ID: "settings.cachecap", Title: "Settings: the next result cache cap (512 MB, 1, 2, 4, 8, 16 GB, then 512 MB); a lower one evicts the least recently used",
			Bindings: []Binding{{Keys: []string{"ctrl+w L"}, Short: "Next cache cap"}},
			Run:      (*App).cmdStorageCap, Keep: true,
		},
	}
}

// storageView shows Settings when it is not the page shown, with the
// cursor on act when act is given.
func (a *App) storageView(act string) {
	if !a.settingsShown() {
		a.showSettings()
		a.focus = PanelCenter
		a.loadSettings()
	}
	if act != "" && !a.selectSetting(act) {
		a.set.stor.want = act // not drawn yet: the cursor goes there once it is
	}
}

// selectSetting puts the Settings cursor on act's row; on a STORAGE row
// the section's rows down to the cache are scrolled into view first.
func (a *App) selectSetting(act string) bool {
	v, ok := a.panels[PanelCenter].view().(*setview.View)
	if !ok {
		return false
	}
	if act != "cachecap" {
		v.Select("cachecap")
	}
	return v.Select(act)
}

func (a *App) cmdStorageMeasure(Args) tea.Cmd {
	if a.set.opts.Storage == nil {
		a.status = "no staticbench home, so there is no storage to measure"
		return nil
	}
	a.storageView("compact") // the section in view
	if !a.measureStorage() {
		a.status = "the stores are being measured already"
		return nil
	}
	a.set.stor.loud = true
	a.status = "measuring each store in the background…"
	return nil
}

// measureStorage starts a measure unless one is running; it reports
// whether it started one.
func (a *App) measureStorage() bool {
	s := &a.set
	st := s.opts.Storage
	if st == nil || s.stor.busy {
		return false
	}
	s.stor.busy = true
	s.ver++
	a.storJob("storage sizes", func(ctx context.Context) tea.Msg {
		r, err := st.Measure(ctx)
		return storMeasuredMsg{Report: r, Err: err}
	}, func(err error) tea.Msg { return storMeasuredMsg{Err: err} })
	return true
}

// storJob runs fn as a job of the bus (the jobs tray lists it and can
// cancel it), or as a command without one. A fn that panics still ends
// with a message, failed's: the state that waits for the job's message
// (a row saying "being indexed", a compact that holds the app's writes)
// is not left waiting for the rest of the session.
func (a *App) storJob(name string, fn func(ctx context.Context) tea.Msg, failed func(error) tea.Msg) {
	run := fn
	fn = func(ctx context.Context) (m tea.Msg) {
		defer func() {
			if p := recover(); p != nil {
				m = failed(fmt.Errorf("%s stopped on a fault in staticbench: %v", name, p))
			}
		}()
		return run(ctx)
	}
	ctx := a.jobCtx()
	if b := a.bus; b != nil {
		b.Go(ctx, name, func(ctx context.Context, publish func(tea.Msg)) error {
			publish(fn(ctx))
			return nil // the Settings rows say how it ended
		})
		return
	}
	a.queued = append(a.queued, func() tea.Msg { return fn(ctx) })
}

func (a *App) applyStorMeasured(m storMeasuredMsg) {
	s := &a.set.stor
	s.busy = false
	a.set.ver++
	switch {
	case errors.Is(m.Err, context.Canceled):
		return
	case m.Err != nil:
		s.err = usererr.Text(m.Err)
		return
	}
	s.err, s.rep, s.at = "", m.Report, a.now()
	if s.armed != "" && !hasBackup(m.Report.Backups, s.armed) {
		s.armed = ""
	}
	if s.want != "" && a.settingsShown() {
		a.selectSetting(s.want)
	}
	s.want = ""
	loud := s.loud
	s.loud = false
	if loud && a.settingsShown() {
		a.status = fmt.Sprintf("the stores measured in %s: %s in all", healthTook(m.Report.Elapsed), storage.Human(m.Report.Total()))
	}
}

func hasBackup(bs []index.Backup, name string) bool {
	for _, b := range bs {
		if b.Name == name {
			return true
		}
	}
	return false
}

// canCompact: a compact needs an index, and none running.
func canCompact(a *App, _ Args) (bool, string) {
	s := &a.set
	switch {
	case s.opts.Storage == nil || !s.opts.Storage.Compactable():
		return false, "no index is open in this staticbench"
	case !s.stor.compact.IsZero():
		return false, "the index is being compacted already"
	}
	return true, ""
}

func (a *App) cmdStorageCompact(Args) tea.Cmd {
	s := &a.set
	if ok, why := canCompact(a, Args{}); !ok {
		a.status = why
		return nil
	}
	a.storageView("compact")
	if busy := s.writing(); busy != "" {
		a.status = "not compacted: " + busy + "; compact when it is done"
		return nil
	}
	s.stor.armed = ""
	s.stor.compact = a.now()
	s.ver++
	st := s.opts.Storage
	a.storJob("compact index", func(ctx context.Context) tea.Msg {
		start := time.Now()
		before, after, err := st.Compact(ctx)
		return storCompactedMsg{Before: before, After: after, Took: time.Since(start), Err: err}
	}, func(err error) tea.Msg { return storCompactedMsg{Err: err} })
	a.status = "compacting index.db in the background (the jobs tray cancels it); this app's writes wait for it"
	return nil
}

// writing is what of this app writes to the index now ("" nothing): a
// compact is not started under it.
func (s *settingsState) writing() string {
	for name, b := range s.busy {
		if b != "" {
			return "corpus " + name + " is being indexed"
		}
	}
	if s.rsBusy != "" {
		return "the rules are being indexed"
	}
	for _, on := range s.indexing {
		if on {
			return "a file you opened is being added to the index"
		}
	}
	return ""
}

// compacting reports whether a compact runs; a write that would queue
// behind it says so in the status line instead.
func (a *App) compacting(what string) bool {
	if a.set.stor.compact.IsZero() {
		return false
	}
	if what != "" {
		a.status = what + " waits: the index is being compacted (the jobs tray shows it)"
	}
	return true
}

func (a *App) applyStorCompacted(m storCompactedMsg) {
	s := &a.set
	s.stor.compact = time.Time{}
	s.ver++
	switch {
	case errors.Is(m.Err, context.Canceled):
		s.stor.last, s.stor.lastBad = "compact cancelled: index.db is as it was", false
	case m.Err != nil:
		s.stor.last, s.stor.lastBad = "not compacted: "+usererr.Text(m.Err), true
	default:
		s.stor.last, s.stor.lastBad = fmt.Sprintf("compacted at %s: %s → %s in %s", a.now().Format("15:04"),
			storage.Human(m.Before.Bytes), storage.Human(m.After.Bytes), m.Took.Round(time.Second)), false
	}
	a.status = s.stor.last
	a.measureStorage()
}

// cursorBackup is the backup under the Settings cursor.
func (a *App) cursorBackup(args Args) (string, bool) {
	if v, ok := a.panels[a.target(args)].view().(*setview.View); ok {
		return strings.CutPrefix(v.CursorAct(), "backup:")
	}
	return "", false
}

// canBackup: the cursor is on a backup's row, or there is only one.
func canBackup(a *App, args Args) (bool, string) {
	if _, ok := a.cursorBackup(args); ok {
		return true, ""
	}
	if bs := a.set.stor.rep.Backups; len(bs) == 1 {
		return true, ""
	}
	return false, "put the cursor on a backup (STORAGE in Settings)"
}

// onBackup is canBackup for the Settings menu.
func onBackup(a *App, id layout.ID) (bool, string) { return canBackup(a, Args{Panel: id}) }

func (a *App) cmdStorageRemove(args Args) tea.Cmd {
	name, ok := a.cursorBackup(args)
	if bs := a.set.stor.rep.Backups; !ok && len(bs) == 1 {
		name, ok = bs[0].Name, true
	}
	if !ok {
		a.storageView("")
		a.status = "put the cursor on a backup (STORAGE in Settings) to remove it"
		return nil
	}
	return a.removeBackup(name)
}

// removeBackup is a backup row's Enter or [remove backup]: the first one
// arms it and says what goes, the second removes it.
func (a *App) removeBackup(name string) tea.Cmd {
	s := &a.set
	if s.opts.Storage == nil {
		return nil
	}
	a.storageView("backup:" + name)
	var b index.Backup
	for _, x := range s.stor.rep.Backups {
		if x.Name == name {
			b = x
		}
	}
	if b.Name == "" {
		a.status = name + " is not one of the index's backups"
		return nil
	}
	if s.stor.armed != name {
		s.stor.armed = name
		s.ver++
		a.status = fmt.Sprintf("Enter (or [yes, remove it]) again deletes %s (%s, the index as schema %d was): it cannot be undone", name, storage.Human(b.Bytes), b.Version)
		return nil
	}
	s.stor.armed = ""
	s.ver++
	st := s.opts.Storage
	a.storJob("remove backup", func(context.Context) tea.Msg {
		b, err := st.RemoveBackup(name)
		return storRemovedMsg{Backup: b, Err: err}
	}, func(err error) tea.Msg { return storRemovedMsg{Err: err} })
	a.status = "removing " + name + "…"
	return nil
}

func (a *App) applyStorRemoved(m storRemovedMsg) {
	s := &a.set.stor
	if m.Err != nil {
		s.last, s.lastBad = "not removed: "+usererr.Text(m.Err), true
	} else {
		s.last, s.lastBad = fmt.Sprintf("removed %s at %s: %s given back", m.Backup.Name, a.now().Format("15:04"), storage.Human(m.Backup.Bytes)), false
		s.want = "compact" // its row is gone: the cursor stays in the section
	}
	a.status = s.last
	a.set.ver++
	a.measureStorage()
}

func (a *App) cmdStorageCap(Args) tea.Cmd {
	s := &a.set
	if s.opts.Storage == nil {
		a.status = "no staticbench home, so there is no result cache"
		return nil
	}
	a.storageView("cachecap")
	s.stor.armed = ""
	was := s.ui.CacheCapMB
	if was <= 0 {
		was = storage.DefaultCapMB
	}
	next := storage.NextCap(s.ui.CacheCapMB)
	s.ui.CacheCapMB = next
	if next == storage.DefaultCapMB {
		s.ui.CacheCapMB = 0 // the default is not written
	}
	s.opts.Storage.SetCacheCap(s.ui.CacheCap())
	s.stor.rep.Cache.Cap = int64(next) << 20
	a.status = fmt.Sprintf("the result cache is kept under %s from now on", storage.Human(int64(next)<<20))
	a.saveUI()
	if next < was && !s.stor.evict {
		s.stor.evict = true
		a.status += ": the least recently used packs over it are being removed"
		st, keep := s.opts.Storage, a.openSamples()
		a.storJob("cache eviction", func(ctx context.Context) tea.Msg {
			ev, err := st.EvictCache(ctx, func(id evidence.BufferID) bool { return keep[id] })
			return storEvictedMsg{Stats: ev, Err: err}
		}, func(err error) tea.Msg { return storEvictedMsg{Err: err} })
	}
	return nil
}

// openSamples are the open tabs' samples: an eviction keeps their packs.
func (a *App) openSamples() map[evidence.BufferID]bool {
	keep := map[evidence.BufferID]bool{}
	for _, t := range a.samples {
		if t != nil && t.buf != nil {
			keep[t.openID] = true
			keep[t.buf.ID] = true
		}
	}
	return keep
}

func (a *App) applyStorEvicted(m storEvictedMsg) {
	s := &a.set.stor
	s.evict = false
	switch {
	case errors.Is(m.Err, context.Canceled):
		return
	case m.Err != nil:
		s.last, s.lastBad = "the cache was not evicted: "+usererr.Text(m.Err), true
	default:
		s.last, s.lastBad = fmt.Sprintf("cache evicted at %s: %s removed (%s), %s kept (%s)", a.now().Format("15:04"),
			pluralIrr(m.Stats.Removed, "pack", "packs"), storage.Human(m.Stats.RemovedBytes), pluralIrr(m.Stats.Kept, "pack", "packs"), storage.Human(m.Stats.KeptBytes)), false
	}
	a.status = s.last
	a.set.ver++
	a.measureStorage()
}

// storageAct is a STORAGE row's or button's action; ok false: not one.
func (a *App) storageAct(kind, name string) (tea.Cmd, bool) {
	if kind != "backup" && a.set.stor.armed != "" {
		a.set.stor.armed = "" // anything else done in Settings disarms a remove
		a.set.ver++
	}
	switch kind {
	case "storage":
		return a.cmdStorageMeasure(Args{}), true
	case "compact":
		return a.cmdStorageCompact(Args{}), true
	case "backup":
		return a.removeBackup(name), true
	case "cachecap":
		return a.cmdStorageCap(Args{}), true
	}
	return nil, false
}

// storageRows is the STORAGE section.
func (a *App) storageRows(wrapW int) []setview.Row {
	s := &a.set
	st := &s.stor
	r := st.rep
	btn := func(label, act string) setview.Seg {
		return setview.Seg{Text: "[" + label + "]", Role: theme.Button, Act: act}
	}
	label := func(text string) setview.Seg { return setview.Seg{Text: pad("   "+text, 17), Role: theme.Dim} }
	size := func(b int64) setview.Seg {
		t := storage.Human(b)
		return setview.Seg{Text: strings.Repeat(" ", max(9-len(t), 0)) + t + "  ", Role: theme.Text}
	}
	var rows []setview.Row
	note := func(text string, role theme.Role) {
		for i, l := range wrapLine(text, wrapW, 3) {
			if i > 0 {
				l = "  " + l
			}
			rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: "   " + l, Role: role}}})
		}
	}
	about := "  what each store takes on disk"
	if !st.at.IsZero() {
		about = "  " + storage.Human(r.Total()) + " in " + tilde(r.Home)
		if r.DiskFree >= 0 {
			about += " · " + storage.Human(r.DiskFree) + " free on its disk"
		}
	}
	rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: "STORAGE", Role: theme.Title}, {Text: about, Role: theme.Dim}},
		Right: []setview.Seg{btn("measure again", "storage")}})
	switch {
	case st.err != "":
		note("could not be measured: "+st.err, theme.LintError)
		return rows
	case st.at.IsZero() && st.busy:
		note("measuring…", theme.Dim)
		return rows
	case st.at.IsZero():
		note("not measured yet: [measure again] measures it", theme.Dim)
		return rows
	}

	// index.db, and Compact.
	what := "index.db, the corpus index · Enter (or ctrl+w C, or [compact]) compacts it in the background"
	ix := setview.Row{Act: "compact", What: what, Segs: []setview.Seg{label("index"), size(r.Index.Bytes + r.Index.WALBytes)}}
	switch {
	case r.Index.Path == "":
		ix = setview.Row{Segs: []setview.Seg{label("index"), {Text: "none yet: a corpus ingest makes index.db", Role: theme.Dim}}}
	case r.IndexErr != "":
		ix.Segs = append(ix.Segs, setview.Seg{Text: "could not be read: " + r.IndexErr, Role: theme.LintError})
	default:
		freeRole := theme.Dim
		if r.Index.FreeShare() > 0.10 {
			freeRole = theme.LintWarning
		}
		ix.Segs = append(ix.Segs, setview.Seg{Text: fmt.Sprintf("%.1f%%", 100*r.Index.FreeShare()), Role: freeRole}, setview.Seg{Text: " free pages", Role: theme.Dim})
		if r.Index.WALBytes > 0 {
			ix.Segs = append(ix.Segs, setview.Seg{Text: " · ", Role: theme.Dim}, setview.Seg{Text: storage.Human(r.Index.WALBytes), Role: theme.Text}, setview.Seg{Text: " WAL", Role: theme.Dim})
		}
	}
	switch {
	case !st.compact.IsZero():
		ix.Segs = append(ix.Segs, setview.Seg{Text: "  compacting since " + st.compact.Local().Format("15:04") + "…", Role: theme.Uncommon})
	case ix.Act != "" && s.opts.Storage.Compactable():
		ix.Right = []setview.Seg{btn("compact", "compact")}
	default:
		ix.Act = ""
	}
	rows = append(rows, ix)

	// The backups.
	if len(r.Backups) == 0 {
		rows = append(rows, setview.Row{Segs: []setview.Seg{label("backup"), {Text: "no backup now: an upgrade of staticbench leaves one here, the index as it was", Role: theme.Dim}}})
	}
	for _, b := range r.Backups {
		row := setview.Row{Act: "backup:" + b.Name, What: "backup " + b.Name + " of index.db · Enter (or [remove backup]) asks, and again removes it",
			Segs: []setview.Seg{label("backup"), size(b.Bytes), {Text: b.Name, Role: theme.Text},
				{Text: fmt.Sprintf(" · schema %d · made %s", b.Version, b.Made.Local().Format("2006-01-02 15:04")), Role: theme.Dim}},
			Right: []setview.Seg{btn("remove backup", "backup:"+b.Name)}}
		if st.armed == b.Name {
			row.Segs = append(row.Segs, setview.Seg{Text: "  Enter again deletes it", Role: theme.LintError})
			row.Right = []setview.Seg{btn("yes, remove it", "backup:"+b.Name)}
		}
		rows = append(rows, row)
	}

	// The sample store, the cache, chaff, the rest.
	rows = append(rows, setview.Row{Segs: []setview.Seg{label("sample store"), size(r.Store.Bytes), {Text: pluralIrr(r.Store.Files, "file", "files"), Role: theme.Dim}}})
	capRole := theme.Dim
	if r.Cache.PackBytes > r.Cache.Cap {
		capRole = theme.LintWarning
	}
	cache := setview.Row{Act: "cachecap", What: "the result cache: each opened sample's engine results, kept under its cap · Enter (or [next cap]) steps the cap",
		Segs: []setview.Seg{label("result cache"), size(r.Cache.PackBytes), {Text: pluralIrr(r.Cache.Packs, "pack", "packs") + " · ", Role: theme.Dim},
			{Text: "cap ", Role: theme.Dim}, {Text: storage.Human(r.Cache.Cap), Role: capRole}},
		Right: []setview.Seg{btn("next cap", "cachecap")}}
	if st.evict {
		cache.Segs = append(cache.Segs, setview.Seg{Text: "  evicting…", Role: theme.Uncommon})
	}
	rows = append(rows, cache,
		setview.Row{Segs: []setview.Seg{label("cache, other"), size(r.Cache.Other()), {Text: "compiled rules, wasm builds, the agent's replies, derived lists, stray files", Role: theme.Dim}}},
		setview.Row{Segs: []setview.Seg{label("chaff"), size(r.Chaff.Bytes), {Text: "the goodware strings filter's builds", Role: theme.Dim}}},
		setview.Row{Segs: []setview.Seg{label("the rest"), size(r.Rest.Bytes), {Text: "cases, rule sets, plugins, settings", Role: theme.Dim}}})
	if st.last != "" {
		role := theme.Dim
		if st.lastBad {
			role = theme.LintError
		}
		note(st.last, role)
	}
	measured := fmt.Sprintf("measured at %s in %s", st.at.Local().Format("15:04"), healthTook(r.Elapsed))
	if st.busy {
		measured = "measuring again…"
	}
	if r.Index.Path != "" && r.IndexErr == "" {
		measured += " · a compact needs up to " + storage.Human(r.Index.CompactNeeds()) + " free and a cancel leaves the index as it was"
	}
	note(measured, theme.Dim)
	return rows
}

// wrapLine is text cut at width w less indent, at spaces (w 0: not cut).
func wrapLine(text string, w, indent int) []string {
	if w-indent < 20 || len([]rune(text)) <= w-indent {
		return []string{text}
	}
	var out []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len([]rune(line))+1+len([]rune(word)) > w-indent {
			out = append(out, line)
			line = word
			continue
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	return append(out, line)
}
