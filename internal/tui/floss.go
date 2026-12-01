package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/inspect"
	setview "staticbench/internal/tui/views/settings"
	"staticbench/internal/tui/views/strs"
)

// FLOSS, set up by the analyst (ADR 0006). Settings →
// FLOSS lists the installs named in ui.toml's [floss] and floss on PATH,
// each with what its probe found (version, dialect, or why it cannot be
// used); Enter on one switches it on or off. Every install that is on
// runs on every file it reads, each in a slot of its own
// (floss.<install>), started once strx has
// ended so a string's first source is strx. The installs that are on,
// their timeout and -L go to the engine pool (SettingsOptions.SetFLOSS →
// FLOSSSet.Use) for the next file opened: open tabs are not rerun, their
// chip says the run is stale. Run FLOSS (ctrl+w f, the Strings menu, the
// palette, the chip) runs the installs on the tab again; the Status
// page's rerun on an install's row runs that one. Probes run in the
// Settings load job; nothing here does I/O on the UI goroutine.

func flossCommands() []Command {
	chip := func(id CommandID, chip, key, what string) Command {
		return Command{
			ID: id, Title: "Strings: FLOSS's " + what + " filter",
			Bindings: []Binding{
				{Keys: []string{"] " + key}, Args: Args{Name: chip, Step: 1}, Title: "Strings: next FLOSS " + what},
				{Keys: []string{"[ " + key}, Args: Args{Name: chip, Step: -1}, Title: "Strings: previous FLOSS " + what},
			},
			Run: func(a *App, args Args) tea.Cmd { return a.cmdFLOSSChip(chip, args) },
		}
	}
	return []Command{
		chip("strs.source", strs.ChipSource, "o", "source (all, FLOSS's output, strx's)"),
		chip("strs.tags", strs.ChipTags, "i", "tags (all, FLOSS's rules, interesting, one tag)"),
		chip("strs.section", strs.ChipSection, "w", "section"),
		chip("strs.structure", strs.ChipStructure, "y", "structure"),
		{
			ID: "strings.floss", Title: "Strings: run FLOSS on this file again (its stack, tight and decoded strings), with every install that is on in Settings",
			Bindings: []Binding{{Keys: []string{"ctrl+w f"}, Short: "Run FLOSS again"}},
			Run:      (*App).cmdRunFLOSS, Keep: true,
		},
	}
}

// The one-line editor's fields for Settings → FLOSS.
const (
	flossPathField    = "settings:floss.path"
	flossNameField    = "settings:floss.name"
	flossTimeoutField = "settings:floss.timeout"
)

type (
	// flossFound is one install's probe: name "" is floss on PATH.
	flossFound struct {
		Name  string
		Probe adapters.FLOSSProbe
	}
	// flossCheckedMsg is a typed path, looked at in a job.
	flossCheckedMsg struct {
		Path string
		Err  error
	}
)

// --- the FLOSS installs on a tab ---

// flossSlots are the FLOSS installs' slots the router plans for t's
// file, and how many of them an install runs on (the rest do not read
// the file).
func (a *App) flossSlots(t *sampleTab) (slots []string, run int) {
	if a.eng == nil || t == nil || t.buf == nil {
		return nil, 0
	}
	for _, r := range a.eng.pipe.Router.Plan(t.buf.Format) {
		if _, ok := adapters.FLOSSSlotSource(r.Slot); ok {
			slots = append(slots, r.Slot)
			if r.Engine != nil {
				run++
			}
		}
	}
	return slots, run
}

// planFLOSS makes t.slots' FLOSS slots the router's plan as it is now
// (Settings may have switched an install since the tab's open) and
// returns them.
func (a *App) planFLOSS(t *sampleTab) []string {
	slots, _ := a.flossSlots(t)
	t.slots = slices.DeleteFunc(t.slots, func(s string) bool { _, ok := adapters.FLOSSSlotSource(s); return ok })
	t.slots = append(t.slots, slots...)
	return slots
}

// startFLOSS starts the FLOSS installs on t's file, once a store, when
// the strings slot has ended: strx's batches are the store's first, so a
// string strx and FLOSS both found has strx as its first source whoever
// was faster (a cached FLOSS result replays in no time). The other
// engines' deferral to the first frame holds for these too.
func (a *App) startFLOSS(t *sampleTab) {
	if a.eng == nil || t == nil || t.ev == nil || t.buf == nil || t.group == nil || t.deferred || t.provisional || t.flossFor == t.ev {
		return
	}
	if !a.strxEnded(t) {
		return
	}
	t.flossFor = t.ev
	slots := a.planFLOSS(t)
	a.eng.pipe.AnalyzeSlots(t.group, engine.Foreground, t.buf, engine.Hints{Format: t.buf.Format, Path: t.path},
		func(slot string) bool { return slices.Contains(slots, slot) })
	// With no install to wait for, the strings have settled here: what
	// waited for them goes on (strx may have ended before the first frame,
	// when the installs could not start yet).
	a.applyDetectorEvidence(t)
	a.startHidden(t)
}

// strxEnded: t's strings slot has ended, or the tab has none.
func (a *App) strxEnded(t *sampleTab) bool {
	if !slices.Contains(t.slots, adapters.SlotStrings) {
		return true
	}
	es, ok := t.ev.Status(adapters.SlotStrings)
	return ok && es.Ended()
}

// flossRunning: a FLOSS install's job of t's is in the job table.
func (a *App) flossRunning(t *sampleTab) bool {
	for _, r := range a.jobs {
		if slot, ok := strings.CutPrefix(r.name, "engine "); ok && r.tab == t {
			if _, floss := adapters.FLOSSSlotSource(slot); floss {
				return true
			}
		}
	}
	return false
}

func notFLOSSSlot(slot string) bool {
	_, ok := adapters.FLOSSSlotSource(slot)
	return !ok
}

// flossChip is the Strings view's chip on t: a stale mark when Settings
// changed FLOSS since the installs ran on it, "" when there is nothing
// to offer.
func (a *App) flossChip(t *sampleTab) string {
	if a.eng == nil || t == nil || t.buf == nil || t.scratch || t.provisional || t.flossGen == a.flossGen {
		return ""
	}
	// Offered only where the rerun can run: an install that is on reads
	// the file.
	if _, run := a.flossSlots(t); run == 0 {
		return ""
	}
	return "FLOSS changed · rerun"
}

func canRunFLOSS(a *App, args Args) (bool, string) {
	if ok, why := canSample(a, args); !ok {
		return false, why
	}
	t := a.sampleTab
	switch {
	case a.eng == nil:
		return false, "no engines are running (--no-engines)"
	case t.scratch || t.provisional || t.group == nil || t.ev == nil:
		return false, "this tab's file is not analyzed yet"
	}
	slots, run := a.flossSlots(t)
	switch {
	case len(slots) == 0:
		return false, "no FLOSS install is switched on (Settings → FLOSS)"
	case run == 0:
		return false, "no FLOSS install that is on reads this file: FLOSS reads x86 and x86_64 PE, ELF and shellcode (flogg reads every file)"
	case t.deferred || !a.strxEnded(t):
		// strx's strings are the store's first: an install's go in after.
		return false, "the file's own strings are still being read: FLOSS runs when they are in"
	case a.flossRunning(t):
		// A second run beside the first would send its strings twice.
		return false, "FLOSS is still running on this file: wait for it, or cancel it in the jobs tray, then run it again"
	}
	return true, ""
}

// cmdRunFLOSS runs the FLOSS installs on the tab's file again: every
// install that is on, or the one whose slot args.Name names (the Status
// page's rerun on its row).
func (a *App) cmdRunFLOSS(args Args) tea.Cmd {
	if ok, why := canRunFLOSS(a, args); !ok {
		a.status = why
		return nil
	}
	t := a.sampleTab
	ran := a.rerunFLOSS(t, args.Name)
	switch {
	case len(ran) == 0 && args.Name != "":
		a.status = strings.TrimPrefix(args.Name, adapters.FLOSSSlotPrefix) + " is not switched on, or does not read this file (Settings → FLOSS)"
	case len(ran) == 0:
		a.status = "no FLOSS install that is on reads this file"
	default:
		a.status = "FLOSS is running on this file again (" + strings.Join(ran, ", ") + ") · its strings come in when it is done; the jobs tray can cancel it"
	}
	return nil
}

// rerunFLOSS runs FLOSS on t's file again: the install in slot only, or
// with "" every install the router plans now. What each sent before goes
// and comes back (from the result cache when nothing about the install
// changed, else from a new run), and with it what was folded against
// FLOSS's strings: the stack strings and the XOR scan's are applied
// again once every string source has settled. It returns the sources of
// the installs started.
func (a *App) rerunFLOSS(t *sampleTab, only string) []string {
	if slots, _ := a.flossSlots(t); only != "" && !slices.Contains(slots, only) {
		return nil // not an install that is on: nothing is dropped for it
	}
	var drop []string
	for _, es := range t.ev.Statuses() {
		if _, ok := adapters.FLOSSSlotSource(es.Slot); ok && (only == "" || es.Slot == only) {
			drop = append(drop, es.Slot)
		}
	}
	for _, slot := range drop {
		t.ev.Reset(slot)
	}
	t.ev.Reset(triage.SlotDetectors)
	t.det.constApplied, t.det.stackApplied, t.xa.applied = nil, nil, nil
	var ran []string
	run := map[string]bool{}
	for _, slot := range a.planFLOSS(t) {
		if only == "" || slot == only {
			run[slot] = true
		}
	}
	for _, r := range a.eng.pipe.Router.Plan(t.buf.Format) {
		if src, ok := adapters.FLOSSSlotSource(r.Slot); ok && run[r.Slot] && r.Engine != nil {
			ran = append(ran, src)
		}
	}
	t.flossFor = t.ev
	if only == "" {
		t.flossGen = a.flossGen
	}
	t.led.ver++
	a.eng.pipe.AnalyzeSlots(t.group, engine.Foreground, t.buf, engine.Hints{Format: t.buf.Format, Path: t.path},
		func(slot string) bool { return run[slot] })
	a.applyDetectorEvidence(t) // the constants now; the stack strings wait for FLOSS
	return ran
}

// --- Settings → FLOSS ---

// probeFLOSS is the load job's look at floss on PATH and each install
// (nil: not looked for).
func (s *settingsState) probeFLOSS(ctx context.Context) []flossFound {
	probe := s.opts.ProbeFLOSS
	if probe == nil {
		return nil
	}
	ins := s.ui.FLOSS.Clone().Installs
	out := []flossFound{{Probe: probe(ctx, "floss", false)}}
	for _, in := range ins {
		out = append(out, flossFound{Name: in.Name, Probe: probe(ctx, in.Path, len(in.Args) > 0)})
	}
	return out
}

func (s *settingsState) flossProbe(name string) (adapters.FLOSSProbe, bool) {
	i := slices.IndexFunc(s.floss, func(f flossFound) bool { return f.Name == name })
	if i < 0 {
		return adapters.FLOSSProbe{}, false
	}
	return s.floss[i].Probe, true
}

// syncFLOSS hands [floss] to the engine pool: the installs that are on
// and how they run. A change that changes what FLOSS finds marks the
// open tabs' runs stale (their chip).
func (a *App) syncFLOSS() {
	s := &a.set
	a.flossGen++
	if s.opts.SetFLOSS != nil {
		s.opts.SetFLOSS(s.ui.FLOSS.Clone())
	}
	s.ver++
}

func (a *App) flossRows() []setview.Row {
	s := &a.set
	f := s.ui.FLOSS
	rows := []setview.Row{{Segs: []setview.Seg{{Text: "FLOSS", Role: theme.Title},
		{Text: "  finds the strings a program hides (stack, tight, decoded): every file with flogg; x86 and x86_64 PE, ELF (FLOSS 4) and shellcode with FLOSS", Role: theme.Dim}}}}
	cell := func(text string, w int, role theme.Role) setview.Seg {
		return setview.Seg{Text: pad(clipCell(text, w-1), w), Role: role}
	}
	note := func(text string, role theme.Role) {
		rows = append(rows, setview.Row{Segs: []setview.Seg{{Text: "   " + text, Role: role}}})
	}
	rows = append(rows, setview.Row{Segs: []setview.Seg{cell("   install", 18, theme.Dim), cell("executable", 34, theme.Dim),
		cell("FLOSS version", 22, theme.Dim), cell("flags", 10, theme.Dim), cell("on", 6, theme.Dim)}})
	install := func(name, label, path string, template, off bool) {
		p, probed := s.flossProbe(name)
		where, wrole := tilde(path), theme.Text
		ver, vrole := "asking…", theme.Uncommon
		dialect := ""
		switch {
		case !probed && s.opts.ProbeFLOSS == nil:
			ver, vrole = "not probed", theme.Dim
		case !probed:
		case p.Path == "":
			ver, vrole = "missing", theme.LintError
		case p.Missing != "":
			ver, vrole = p.Missing, theme.LintWarning
		default:
			ver = p.Version
			dialect = map[string]string{adapters.FLOSSDialectV3: "FLOSS 3", adapters.FLOSSDialectV4: "FLOSS 4", adapters.FLOSSDialectGo: "FLOSS-GO"}[p.Dialect]
		}
		if name == "" && p.Path != "" {
			where = tilde(p.Path)
		}
		if template && dialect != "" {
			dialect = "its args"
		}
		on, orole := "yes", theme.TestPass
		what := "FLOSS install " + label + " is on: it runs on every file it reads · Enter switches it off"
		if off {
			on, orole = "no", theme.Dim
			what = "FLOSS install " + label + " is off · Enter switches it on for the next file opened (ctrl+w f runs it on this one)"
		}
		var right []setview.Seg
		if name != "" {
			right = []setview.Seg{{Text: "[forget]", Role: theme.Button, Act: "flossrm:" + name}}
		}
		rows = append(rows, setview.Row{Act: "floss:" + name, What: what, Right: right,
			Segs: []setview.Seg{cell("   "+label, 18, theme.Text), cell(where, 34, wrole), cell(ver, 22, vrole), cell(dialect, 10, theme.Text),
				// The switch itself: a click on it is Enter on the row.
				{Text: on, Role: orole, Act: "floss:" + name}}})
	}
	install("", "floss on PATH", "floss", false, f.PathOff)
	for _, in := range f.Installs {
		install(in.Name, in.Name, in.Path, len(in.Args) > 0, in.Off)
	}
	rows = append(rows, setview.Row{Act: "flossadd", What: "name a FLOSS executable: FLOSS 3, a FLOSS 4 build, or a fork (FLOSS-GO)",
		Segs: []setview.Seg{{Text: "   "}, {Text: "[+ add a FLOSS install…]", Role: theme.Button, Act: "flossadd"}}})
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	val := func(act, label, value, what string, set bool, extra string) {
		from := setview.Seg{Text: "default", Role: theme.Dim}
		if set {
			from = setview.Seg{Text: "set here", Role: theme.Uncommon}
		}
		rows = append(rows, setview.Row{Act: act, What: what,
			Segs: []setview.Seg{cell("   "+label, 18, theme.Text), cell(value, 10, theme.TitleFocus), from, {Text: "  " + extra, Role: theme.Dim}}})
	}
	timeout := adapters.DefaultFLOSSTimeout
	if d := f.TimeoutDur(); d > 0 {
		timeout = d
	}
	val("flosstimeout", "time limit", timeout.String(), "how long one FLOSS run may take · Enter types another (seconds, or 90s, 5m; empty: 5m)", f.Timeout != "",
		"a run that takes longer is stopped: the file's other strings stand")
	val("flosslarge", "large files", yes(f.LargeFile), "-L: FLOSS deobfuscates a file over its limit · Enter switches it", f.LargeFile,
		"off: FLOSS is not run on a file over 16 MiB (FLOSS 3) or 64 MiB (FLOSS 4)")
	if s.opts.FLOSSFlag != "" {
		note("--floss "+s.opts.FLOSSFlag+" was given: it alone runs this session, whichever installs are on here", theme.LintWarning)
	}
	note("every install that is on runs on every file it reads, each a source of its own in Strings and on the Status page", theme.Dim)
	note("kept in ui.toml's [floss] · a fork's own flags go in its [[floss.install]] args · never run by corpus analyze or ingest", theme.Dim)
	return rows
}

// flossAct runs a Settings action of FLOSS's; false when act is not one.
func (a *App) flossAct(kind, name string) bool {
	s := &a.set
	switch kind {
	case "floss":
		a.switchFLOSS(name)
	case "flossrm":
		i := slices.IndexFunc(s.ui.FLOSS.Installs, func(in config.UIFLOSSInstall) bool { return in.Name == name })
		if i < 0 {
			return true
		}
		wasOn := !s.ui.FLOSS.Installs[i].Off
		s.ui.FLOSS.Installs = slices.Delete(slices.Clone(s.ui.FLOSS.Installs), i, i+1)
		a.status = "FLOSS install " + name + " forgotten (the program is left where it is)"
		s.floss = slices.DeleteFunc(slices.Clone(s.floss), func(f flossFound) bool { return f.Name == name })
		if wasOn {
			a.syncFLOSS() // one that was off ran on no tab: none is stale
		}
		s.ver++
		a.saveUI()
	case "flossadd":
		a.openWizEdit(flossPathField, "FLOSS executable: its full path (FLOSS 3, a FLOSS 4 build, or a fork)", "")
		a.status = "type the executable's full path · Enter looks at it · Esc cancels"
	case "flosstimeout":
		cur := ""
		if d := s.ui.FLOSS.TimeoutDur(); d > 0 {
			cur = strconv.Itoa(int(d / time.Second))
		}
		a.openWizEdit(flossTimeoutField, "one FLOSS run's time limit: seconds, or 90s, 5m (empty: 5m)", cur)
		a.status = "type the time limit · Enter keeps it in ui.toml · Esc cancels"
	case "flosslarge":
		s.ui.FLOSS.LargeFile = !s.ui.FLOSS.LargeFile
		a.status = "large files: FLOSS is given -L and deobfuscates a file over its limit (it may take minutes)"
		if !s.ui.FLOSS.LargeFile {
			a.status = "large files: FLOSS is not run on a file over its limit"
		}
		a.syncFLOSS()
		a.saveUI()
	default:
		return false
	}
	return true
}

// switchFLOSS switches the install name on or off ("" is floss on PATH).
func (a *App) switchFLOSS(name string) {
	s := &a.set
	label, off := "floss on PATH", false
	if name == "" {
		s.ui.FLOSS.PathOff = !s.ui.FLOSS.PathOff
		off = s.ui.FLOSS.PathOff
	} else {
		i := slices.IndexFunc(s.ui.FLOSS.Installs, func(in config.UIFLOSSInstall) bool { return in.Name == name })
		if i < 0 {
			a.status = "no FLOSS install " + name
			return
		}
		ins := slices.Clone(s.ui.FLOSS.Installs)
		ins[i].Off = !ins[i].Off
		s.ui.FLOSS.Installs = ins
		label, off = name, ins[i].Off
	}
	a.syncFLOSS()
	a.saveUI()
	switch {
	case off:
		a.status = label + " is off: it does not run on the next file opened"
	default:
		a.status = label + " is on: it runs on the next file opened · ctrl+w f runs it on the file open here"
		if p, ok := s.flossProbe(name); ok && p.Missing != "" {
			a.status += " (it cannot run: " + p.Missing + ")"
		}
	}
	if s.opts.FLOSSFlag != "" {
		a.status = "kept for the next session: --floss " + s.opts.FLOSSFlag + " alone runs this one"
	}
}

// applyFLOSSEdit takes a value typed in the one-line editor; false when
// the field is not one of these.
func (a *App) applyFLOSSEdit(field, value string) bool {
	s := &a.set
	v := strings.TrimSpace(value)
	switch field {
	case flossPathField:
		if v == "" {
			a.status = "no FLOSS install added"
			return true
		}
		if rest, ok := strings.CutPrefix(v, "~/"); ok {
			if home, err := os.UserHomeDir(); err == nil {
				v = filepath.Join(home, rest)
			}
		}
		if !filepath.IsAbs(v) {
			a.status = "no FLOSS install added: give the executable's full path (" + v + " is not one)"
			return true
		}
		path := filepath.Clean(v)
		a.queued = append(a.queued, func() tea.Msg { return flossCheckedMsg{Path: path, Err: checkExecutable(path)} })
		a.status = "looking at " + tilde(path) + "…"
	case flossNameField:
		path := s.flossPending
		s.flossPending = ""
		if path == "" {
			return true
		}
		name := flossName(s.ui.FLOSS.Installs, cmpOr(v, filepath.Base(path)))
		s.ui.FLOSS.Installs = append(slices.Clone(s.ui.FLOSS.Installs), config.UIFLOSSInstall{Name: name, Path: path})
		a.syncFLOSS()
		a.saveUI()
		a.loadSettings() // its version and dialect
		a.status = "FLOSS install " + name + " added: it is on, and runs on the next file opened · Enter on its row switches it off"
	case flossTimeoutField:
		if v == "" {
			s.ui.FLOSS.Timeout = ""
			a.status = "one FLOSS run may take " + adapters.DefaultFLOSSTimeout.String() + " (the default)"
		} else {
			n, err := parseSeconds(v)
			if err != nil {
				a.status = "timeout not changed: " + err.Error()
				return true
			}
			d := time.Duration(n) * time.Second
			s.ui.FLOSS.Timeout = d.String()
			a.status = "one FLOSS run may take " + d.String() + " from the next file opened"
		}
		a.syncFLOSS()
		a.saveUI()
	default:
		return false
	}
	return true
}

// applyFLOSSChecked asks the new install's name once its path checks out.
func (a *App) applyFLOSSChecked(m flossCheckedMsg) {
	if m.Err != nil {
		a.status = "no FLOSS install added: " + m.Err.Error()
		return
	}
	a.set.flossPending = m.Path
	a.openWizEdit(flossNameField, "a name for this FLOSS install", flossName(a.set.ui.FLOSS.Installs, filepath.Base(m.Path)))
	a.status = "name it · Enter adds it · Esc cancels"
}

// checkExecutable: path is a file this user may run. It reads the file
// system: call it in a job.
func checkExecutable(path string) error {
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%s does not exist", tilde(path))
	case err != nil:
		return err
	case fi.IsDir():
		return fmt.Errorf("%s is a folder", tilde(path))
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a file", tilde(path))
	case fi.Mode().Perm()&0o111 == 0:
		return fmt.Errorf("%s is not executable", tilde(path))
	}
	return nil
}

// flossName is name, or name-2, name-3… when an install has it already.
func flossName(ins []config.UIFLOSSInstall, name string) string {
	taken := func(n string) bool {
		return slices.ContainsFunc(ins, func(in config.UIFLOSSInstall) bool { return in.Name == n })
	}
	if !taken(name) {
		return name
	}
	for i := 2; ; i++ {
		if n := name + "-" + strconv.Itoa(i); !taken(n) {
			return n
		}
	}
}

// cmdFLOSSChip steps one of the Strings view's FLOSS chips.
func (a *App) cmdFLOSSChip(chip string, args Args) tea.Cmd {
	v, ok := viewOf[views.FLOSSChipper](a, args)
	if !ok {
		return nil
	}
	if !v.StepFLOSS(chip, max(min(args.Step, 1), -1)) {
		a.status = "FLOSS has said nothing of this file yet: no tags, sections or structures to filter by (ctrl+w f runs it again)"
	}
	return nil
}

// flossRun is the Inspector's FLOSS section for t:
// what each FLOSS install that ran said of its run on the file, kept by
// its adapter for the runs of this process. A result replayed from the
// cache has only a note. Nothing here does I/O: the facts are the
// adapters' memory.
func (a *App) flossRun(t *sampleTab) inspect.FLOSSRun {
	var r inspect.FLOSSRun
	if t == nil || t.buf == nil || t.ev == nil || a.eng == nil {
		return r
	}
	var notes []string
	for _, rt := range a.eng.pipe.Router.Plan(t.buf.Format) {
		fl, ok := rt.Engine.(*adapters.FLOSS)
		if !ok {
			continue
		}
		if es, ok := t.ev.Status(rt.Slot); !ok || !es.Done {
			continue
		}
		name := fl.Source()
		r.Facts = append(r.Facts, inspect.Fact{Label: "install", Value: name})
		f, ok := fl.Facts(t.buf.ID)
		if !ok {
			notes = append(notes, name+": from the result cache or not run (the Status page says which); ctrl+w f runs FLOSS again for its timings and decoder candidates")
			continue
		}
		found := fmt.Sprintf("%s static · %s stack · %s tight · %s decoded", views.Commas(f.Static), views.Commas(f.Stack), views.Commas(f.Tight), views.Commas(f.Decoded))
		if f.Xor > 0 {
			// FLOSS-GO's -xor pass: listed as kind xor.
			found += fmt.Sprintf(" · %s xor", views.Commas(f.Xor))
		}
		r.Facts = append(r.Facts,
			inspect.Fact{Label: "version", Value: f.Version},
			inspect.Fact{Label: "dialect", Value: f.Dialect},
			inspect.Fact{Label: "path", Value: f.Path},
			inspect.Fact{Label: "language", Value: strings.TrimSpace(f.Language + " " + f.LanguageVersion)},
			inspect.Fact{Label: "strings", Value: found},
			inspect.Fact{Label: "ran", Value: flossTimes(f.Runtime)})
		if !f.Layout {
			notes = append(notes, name+": no layout: FLOSS gave no tags, sections or structures")
		}
		for _, d := range f.Decoders {
			if !slices.ContainsFunc(r.Decoders, func(x inspect.FLOSSDecoder) bool { return x.VA == d.VA }) {
				r.Decoders = append(r.Decoders, inspect.FLOSSDecoder{VA: d.VA, Offset: d.Offset, Score: d.Score, Xrefs: d.Xrefs})
			}
		}
	}
	r.Note = strings.Join(notes, " · ")
	return r
}

// flossTimes is a run's timings: "27.9 s (vivisect 18.2 s, stack 6.8 s…)",
// the phases that took a tenth of a second or more, longest first.
func flossTimes(rt adapters.FLOSSRuntime) string {
	if rt.Total <= 0 {
		return ""
	}
	type phase struct {
		name string
		s    float64
	}
	ps := []phase{{"vivisect", rt.Vivisect}, {"features", rt.FindFeatures}, {"static", rt.StaticStrings}, {"layout", rt.Layout},
		{"tags", rt.Tags}, {"language", rt.LanguageStrings}, {"stack", rt.StackStrings}, {"tight", rt.TightStrings}, {"decoded", rt.DecodedStrings}}
	slices.SortStableFunc(ps, func(a, b phase) int { return cmp.Compare(b.s, a.s) })
	var parts []string
	for _, p := range ps {
		if p.s >= 0.1 {
			parts = append(parts, fmt.Sprintf("%s %.1f s", p.name, p.s))
		}
	}
	out := fmt.Sprintf("%.1f s", rt.Total)
	if len(parts) > 0 {
		out += " (" + strings.Join(parts, ", ") + ")"
	}
	return out
}
