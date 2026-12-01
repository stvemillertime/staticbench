package tui

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/engine"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/storage"
	"staticbench/internal/theme"
	"staticbench/internal/tui/views"
)

// fakeStorage answers STORAGE with a report and records what was asked.
type fakeStorage struct {
	rep                      storage.Report
	measureN, compactN       int
	removed                  []string
	caps                     []int64
	evictN                   int
	compactErr               error
	noIndex                  bool
	evictKeep                func(evidence.BufferID) bool
	compactBefore, compactAf index.FileStats
}

func (f *fakeStorage) Measure(context.Context) (storage.Report, error) {
	f.measureN++
	r := f.rep
	r.Backups = slices.Clone(r.Backups)
	return r, nil
}
func (f *fakeStorage) Compactable() bool { return !f.noIndex }
func (f *fakeStorage) Compact(context.Context) (index.FileStats, index.FileStats, error) {
	f.compactN++
	return f.compactBefore, f.compactAf, f.compactErr
}
func (f *fakeStorage) RemoveBackup(name string) (index.Backup, error) {
	f.removed = append(f.removed, name)
	for i, b := range f.rep.Backups {
		if b.Name == name {
			f.rep.Backups = slices.Delete(f.rep.Backups, i, i+1)
			return b, nil
		}
	}
	return index.Backup{}, index.ErrNotBackup
}
func (f *fakeStorage) SetCacheCap(b int64) { f.caps = append(f.caps, b) }
func (f *fakeStorage) EvictCache(_ context.Context, keep func(evidence.BufferID) bool) (engine.EvictStats, error) {
	f.evictN++
	f.evictKeep = keep
	return engine.EvictStats{Removed: 3, RemovedBytes: 3 << 20, Kept: 1, KeptBytes: 1 << 20}, nil
}

func storageApp(t *testing.T, st Storage, up Upkeep, w, h int) *App {
	t.Helper()
	a, err := New(Options{Theme: theme.MonoTheme(), Now: (&clock{t: time.Date(2026, 11, 22, 9, 41, 0, 0, time.Local)}).now,
		Settings: SettingsOptions{Upkeep: up, Storage: st, SweepEvery: -1}})
	if err != nil {
		t.Fatal(err)
	}
	a.Update(tea.WindowSizeMsg{Width: w, Height: h})
	return a
}

func realishReport() storage.Report {
	made := time.Date(2026, 11, 21, 23, 52, 0, 0, time.Local)
	return storage.Report{
		Home:     "/data/sbhome",
		Index:    index.FileStats{Path: "/data/sbhome/index.db", Bytes: 4338 << 20, PageSize: 4096, Pages: 1110528, FreePages: 3331},
		Backups:  []index.Backup{{Path: "/data/sbhome/index.db.bak-8", Name: "index.db.bak-8", Version: 8, Bytes: 3686 << 20, Made: made}},
		Store:    storage.Size{Bytes: 211 << 30, Files: 588877},
		Cache:    storage.Cache{Size: storage.Size{Bytes: 364 << 20, Files: 280}, Packs: 4, PackBytes: 536 << 10, Cap: engine.DefaultCacheCap},
		Chaff:    storage.Size{Bytes: 1834 << 20},
		Rest:     storage.Size{Bytes: 12 << 20},
		DiskFree: 400 << 30,
		Elapsed:  2900 * time.Millisecond,
	}
}

// TestStorageSettings: STORAGE is measured in a
// job the first time Settings opens and draws each store; [compact],
// Enter on the index row, ctrl+w C and the palette compact (not while a
// sweep writes; a sweep waits for it); a backup is removed only on the
// second Enter or click, and anything else disarms it; the cache cap
// steps through ui.toml and a lower one evicts, the open tabs kept; every
// word drawn is in the glossary.
func TestStorageSettings(t *testing.T) {
	mal := index.Corpus{ID: 3, Name: "malware", Polarity: index.Mal, Root: "/data/malware"}
	up := &fakeUpkeep{corpora: []index.CorpusStat{{Corpus: mal, Files: 49928}}}
	st := &fakeStorage{rep: realishReport(),
		compactBefore: index.FileStats{Bytes: 4338 << 20}, compactAf: index.FileStats{Bytes: 4300 << 20}}
	a := storageApp(t, st, up, 170, 200)
	clickTool(t, a, "⚙")
	settle(a)
	if st.measureN != 1 {
		t.Fatalf("opening Settings measured %d times, want 1", st.measureN)
	}
	lines := plain(a)
	for _, want := range []string{
		"STORAGE  221.0 GB in /data/sbhome · 400.0 GB free on its disk",
		"[measure again]",
		"index            4.2 GB  0.3% free pages",
		"[compact]",
		"backup           3.6 GB  index.db.bak-8 · schema 8 · made 2026-11-21 23:52",
		"[remove backup]",
		"sample store   211.0 GB  588,877 files",
		"result cache     536 KB  4 packs · cap 2.0 GB",
		"[next cap]",
		"cache, other   363.5 MB  compiled rules, wasm builds",
		"chaff            1.8 GB",
		"the rest        12.0 MB",
		"measured at 09:41 in 2.9s · a compact needs up to 8.5 GB free",
	} {
		if !hasLine(lines, want) {
			t.Errorf("no %q in:\n%s", want, strings.Join(lines, "\n"))
		}
	}
	pressDrain(a, ",")
	settle(a)
	if st.measureN != 1 {
		t.Errorf("Settings opened twice measured %d times", st.measureN)
	}

	// Every word is explained.
	all := strings.Join(lines, "\n")
	for _, term := range []string{"STORAGE", "measure again", "index", "free pages", "compact", "backup", "remove backup", "schema", "made",
		"sample store", "result cache", "packs", "cap", "next cap", "cache, other", "chaff", "the rest", "free on its disk", "measured at"} {
		if !strings.Contains(all, term) {
			t.Errorf("%q is never drawn", term)
		}
		if glossFor("Settings", term) == "" {
			t.Errorf("%q has no glossary entry", term)
		}
	}
	x, y := chipAt(t, a, "4.2 GB  0.3%", "free pages")
	if title, text, ok := a.explainAt(x+1, y); !ok || title != "free pages" || text == "" {
		t.Errorf("hover over free pages: %q %q %v", title, text, ok)
	}

	// Compact: the button.
	x, y = chipAt(t, a, "0.3% free pages", "[compact]")
	clickDrain(a, x+1, y, tea.MouseLeft)
	settle(a)
	if st.compactN != 1 || !strings.Contains(a.Status(), "compacted at 09:41: 4.2 GB → 4.2 GB") || st.measureN != 2 {
		t.Errorf("[compact]: %d compacts, %d measures, status %q", st.compactN, st.measureN, a.Status())
	}
	if !hasLine(plain(a), "compacted at 09:41") {
		t.Error("the page does not say what the compact did")
	}
	// A click on the row and Enter.
	x, y = chipAt(t, a, "0.3% free pages", "free pages")
	clickDrain(a, x, y, tea.MouseLeft)
	pressDrain(a, "enter")
	settle(a)
	if st.compactN != 2 {
		t.Errorf("Enter on the index row: %d compacts (status %q)", st.compactN, a.Status())
	}
	// ctrl+w C, from another page too.
	clickTool(t, a, "Rules")
	pressDrain(a, "ctrl+w", "C")
	settle(a)
	if st.compactN != 3 || !a.settingsShown() {
		t.Errorf("ctrl+w C: %d compacts, Settings shown %v (status %q)", st.compactN, a.settingsShown(), a.Status())
	}
	// The palette.
	paletteRun(t, a, "compact index", "settings.compact")
	if st.compactN != 4 {
		t.Errorf("the palette: %d compacts (status %q)", st.compactN, a.Status())
	}
	// A cancel, a failure.
	st.compactErr = context.Canceled
	pressDrain(a, "ctrl+w", "C")
	settle(a)
	if !strings.Contains(a.Status(), "compact cancelled: index.db is as it was") {
		t.Errorf("a cancelled compact: %q", a.Status())
	}
	st.compactErr = storage.ErrLocked
	pressDrain(a, "ctrl+w", "C")
	settle(a)
	if !strings.Contains(a.Status(), "not compacted: another staticbench is writing to the index") || !hasLine(plain(a), "not compacted: another staticbench") {
		t.Errorf("a locked compact: %q", a.Status())
	}
	st.compactErr = nil
	// Not while this app writes to the index; a sweep waits for one.
	n := st.compactN
	a.set.busy["malware"] = "looking for new files…"
	pressDrain(a, "ctrl+w", "C")
	settle(a)
	if st.compactN != n || !strings.Contains(a.Status(), "not compacted: corpus malware is being indexed") {
		t.Errorf("compact under a sweep: %d, %q", st.compactN-n, a.Status())
	}
	delete(a.set.busy, "malware")
	a.set.stor.compact = a.now()
	a.set.ver++
	a.sweep("malware")
	if a.set.busy["malware"] != "" || !strings.Contains(a.Status(), "malware's sweep waits: the index is being compacted") {
		t.Errorf("a sweep under a compact: busy %q, status %q", a.set.busy["malware"], a.Status())
	}
	if ok, why := canCompact(a, Args{}); ok || why == "" {
		t.Error("a second compact can start under the first")
	}
	if l := plain(a); !hasLine(l, "compacting since 09:41…") || slices.ContainsFunc(l, func(s string) bool {
		return strings.Contains(s, "compacting since") && strings.Contains(s, "[compact]")
	}) {
		t.Errorf("a compact in flight:\n%s", strings.Join(l, "\n"))
	}
	a.set.stor.compact = time.Time{}
	a.set.ver++

	// Remove a backup: the first click arms, the second removes.
	x, y = chipAt(t, a, "index.db.bak-8", "[remove backup]")
	clickDrain(a, x+1, y, tea.MouseLeft)
	settle(a)
	if len(st.removed) != 0 || !strings.Contains(a.Status(), "again deletes index.db.bak-8 (3.6 GB") {
		t.Fatalf("the first [remove backup]: removed %v, status %q", st.removed, a.Status())
	}
	if l := plain(a); !hasLine(l, "Enter again deletes it") || !hasLine(l, "[yes, remove it]") {
		t.Errorf("an armed backup:\n%s", strings.Join(l, "\n"))
	}
	for _, term := range []string{"yes, remove it", "Enter again deletes it"} {
		if glossFor("Settings", term) == "" {
			t.Errorf("%q has no glossary entry", term)
		}
	}
	// Anything else disarms it.
	x, y = chipAt(t, a, "STORAGE", "[measure again]")
	clickDrain(a, x+1, y, tea.MouseLeft)
	settle(a)
	if a.set.stor.armed != "" || hasLine(plain(a), "[yes, remove it]") {
		t.Error("[measure again] did not disarm the removal")
	}
	// Enter twice on the row removes it.
	x, y = chipAt(t, a, "index.db.bak-8", "index.db.bak-8")
	clickDrain(a, x, y, tea.MouseLeft)
	pressDrain(a, "enter")
	if len(st.removed) != 0 {
		t.Fatalf("one Enter removed %v", st.removed)
	}
	pressDrain(a, "enter")
	settle(a)
	if !slices.Equal(st.removed, []string{"index.db.bak-8"}) || !strings.Contains(a.Status(), "removed index.db.bak-8 at 09:41: 3.6 GB given back") {
		t.Errorf("Enter twice: removed %v, status %q", st.removed, a.Status())
	}
	if l := plain(a); !hasLine(l, "backup        no backup now: an upgrade of staticbench leaves one here") {
		t.Errorf("after the removal:\n%s", strings.Join(l, "\n"))
	}
	// The palette, with one backup and the cursor elsewhere: twice.
	st.rep.Backups = realishReport().Backups
	pressDrain(a, "ctrl+w", "C") // re-measured after it, so the backup is listed again
	settle(a)
	paletteRun(t, a, "remove the index backup", "settings.backup.remove")
	if len(st.removed) != 1 {
		t.Fatalf("the palette's first remove deleted it")
	}
	paletteRun(t, a, "remove the index backup", "settings.backup.remove")
	if len(st.removed) != 2 {
		t.Errorf("the palette twice: removed %v (status %q)", st.removed, a.Status())
	}

	// The cache cap: Enter on the row steps it up, kept in ui.toml.
	x, y = chipAt(t, a, "result cache", "4 packs")
	clickDrain(a, x, y, tea.MouseLeft)
	pressDrain(a, "enter")
	settle(a)
	if a.set.ui.CacheCapMB != 4096 || !slices.Equal(st.caps, []int64{4096 << 20}) || st.evictN != 0 {
		t.Errorf("Enter on the cache: ui %d, caps %v, evictions %d", a.set.ui.CacheCapMB, st.caps, st.evictN)
	}
	if !hasLine(plain(a), "4 packs · cap 4.0 GB") {
		t.Error("the row does not show the new cap")
	}
	// [next cap] to 8, 16, then 512 MB: a lower cap evicts, the open
	// tabs kept.
	for range 3 {
		x, y = chipAt(t, a, "result cache", "[next cap]")
		clickDrain(a, x+1, y, tea.MouseLeft)
		settle(a)
	}
	if a.set.ui.CacheCapMB != 512 || st.evictN != 1 || st.evictKeep == nil {
		t.Errorf("down to 512 MB: ui %d, evictions %d", a.set.ui.CacheCapMB, st.evictN)
	}
	if !strings.Contains(a.Status(), "cache evicted at 09:41: 3 packs removed (3.0 MB), 1 pack kept (1.0 MB)") {
		t.Errorf("the eviction's status %q", a.Status())
	}
	// The palette steps it too; back at the default it is not written.
	paletteRun(t, a, "result cache cap", "settings.cachecap")
	paletteRun(t, a, "result cache cap", "settings.cachecap")
	if a.set.ui.CacheCapMB != 0 || st.caps[len(st.caps)-1] != 0 {
		t.Errorf("back at 2 GB: ui %d, cap %d", a.set.ui.CacheCapMB, st.caps[len(st.caps)-1])
	}

	// The keys: ctrl+w L steps the cap, ctrl+w S measures, ctrl+w R
	// twice removes the only backup.
	pressDrain(a, "ctrl+w", "L")
	settle(a)
	if a.set.ui.CacheCapMB != 4096 {
		t.Errorf("ctrl+w L: cap %d", a.set.ui.CacheCapMB)
	}
	before := st.measureN
	pressDrain(a, "ctrl+w", "S")
	settle(a)
	if st.measureN != before+1 {
		t.Errorf("ctrl+w S: %d measures", st.measureN-before)
	}
	st.rep.Backups = realishReport().Backups
	pressDrain(a, "ctrl+w", "S")
	settle(a)
	pressDrain(a, "ctrl+w", "R")
	settle(a)
	if len(st.removed) != 2 {
		t.Fatalf("one ctrl+w R removed it")
	}
	pressDrain(a, "ctrl+w", "R")
	settle(a)
	if len(st.removed) != 3 {
		t.Errorf("ctrl+w R twice: removed %v (status %q)", st.removed, a.Status())
	}
	pressDrain(a, "ctrl+w", "R")
	if !strings.Contains(a.Status(), "put the cursor on a backup") {
		t.Errorf("ctrl+w R with no backup: %q", a.Status())
	}

	// The palette measures again; the context menu has each.
	before = st.measureN
	paletteRun(t, a, "measure each store", "settings.storage")
	if st.measureN != before+1 {
		t.Errorf("the palette's measure: %d", st.measureN-before)
	}
	for _, id := range []CommandID{"settings.storage", "settings.compact", "settings.backup.remove", "settings.cachecap"} {
		found := false
		for _, it := range menuTable[views.ObjSettings] {
			found = found || it.Command == id
		}
		if !found {
			t.Errorf("the Settings menu has no %s", id)
		}
	}

	// No index open: no [compact], and ctrl+w C says why.
	ni := storageApp(t, &fakeStorage{rep: realishReport(), noIndex: true}, nil, 170, 200)
	clickTool(t, ni, "⚙")
	settle(ni)
	if hasLine(plain(ni), "[compact]") {
		t.Error("[compact] without an index")
	}
	pressDrain(ni, "ctrl+w", "C")
	if !strings.Contains(ni.Status(), "no index is open") {
		t.Errorf("ctrl+w C without an index: %q", ni.Status())
	}
}

// paletteRun types words into the palette and runs command id.
func paletteRun(t *testing.T, a *App, words string, id CommandID) {
	t.Helper()
	press(a, "ctrl+p")
	for _, r := range words {
		k := string(r)
		if k == " " {
			k = "space"
		}
		press(a, k)
	}
	i, _ := paletteRow(t, a, id)
	for a.palette.sel != i {
		press(a, "down")
	}
	pressDrain(a, "enter")
	settle(a)
}
