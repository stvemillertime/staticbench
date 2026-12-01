package triage

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"staticbench/internal/code"
	"staticbench/internal/code/stackstr"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/rulesets/rulesrc"
	"staticbench/internal/runlog"
	"staticbench/internal/session"
)

// The ledger of an open: one runlog.Step for every
// processor and subsystem, whatever happened to it. Steps is the one
// place they are made, from Facts: what the headless run has in its
// locals and the TUI in its tab. Both fill the same Facts, so the CLI's
// STATUS block and the Status page say the same thing of one file.

// Facts is what an open knows of its own steps.
type Facts struct {
	Format evidence.FormatInfo
	Size   int64
	// Store has the engine slots' statuses and the evidence the counts
	// are read from.
	Store *session.Store
	// Routes is the router's plan for the buffer, so a slot not heard
	// from yet has a row (running); nil: only the slots heard from.
	Routes []engine.Route
	// Modules names how YARA-X's module outputs are read: "capi", "dump",
	// or "" for a build or a pool with none (native parsers only).
	Modules string
	// FLOSS says why no FLOSS adapter is in the pool at all ("" when
	// there is one): then the strings slot's steps cannot say it.
	FLOSS string

	Digests Outcome // md5, sha1, TLSH
	Code    CodeFacts
	Xor     XorFacts
	Hidden  Counted
	// Stack is what StackEvidence said of the detector's strings against
	// the store's: how many are rows of their own, how many a string
	// FLOSS (or strx) had already.
	Stack StackFacts
	// Prevalence is the corpus lookup of the keys; Chaff the goodware
	// verdicts of the strings.
	Prevalence LookupFacts
	Chaff      LookupFacts
	// Elapsed is how long a step took, by its ID, where the caller timed it.
	Elapsed map[string]time.Duration
	// Strings are the store's strings by source when the caller has
	// counted them itself, and StringsLater says it will (the TUI counts
	// a large store's off the UI goroutine): then nil is "not counted
	// yet", and Steps reads no string. With neither, Steps counts them.
	Strings      *session.StringStats
	StringsLater bool
	// Startup is what the app could not set up as it started (Notice):
	// the session's, the same for every sample.
	Startup []Notice
	// Stopped says the open was stopped before its end and why ("stopped
	// at the sample deadline …"): a step that had not ended is partial
	// with this, not running and not failed.
	Stopped string
}

// Notice is one thing the app could not set up as it started, which it
// works without: What names it in a word or two ("settings", "theme"),
// Why says what happened and what is in use instead. Before the ledger
// these were lines on stderr, behind the TUI's screen.
type Notice struct {
	What string `json:"what"`
	Why  string `json:"why"`
}

// Outcome is a step with nothing to count.
type Outcome struct {
	Done bool
	Err  error
}

// Counted is a step that counts what it found.
type Counted struct {
	Done  bool
	Err   error
	Count int
}

// LookupFacts is a lookup against something the home may not have.
type LookupFacts struct {
	// Have: there is an index (a chaff build) to ask.
	Have bool
	Done bool
	Err  error
	// Asked is how many keys (strings) were asked about.
	Asked int
}

// StackFacts are StackEvidence's counts.
type StackFacts struct {
	Done      bool
	Kept, Dup int
}

// XorFacts is the scan for XOR-encoded addresses.
type XorFacts struct {
	Done bool
	// TooLarge: the buffer is over XorScanMax and was not scanned.
	TooLarge bool
	Err      error
	Hits     int
	// New is how many of the hits became rows of their own (the rest
	// FLOSS-GO's -xor pass, or a string, had already).
	New int
}

// CodeFacts are the code steps: the native parse and what is built on it.
type CodeFacts struct {
	// Off: the run was asked for no code steps (Options.NoCode).
	Off bool
	// Parsed: the native parse ended; File is its result (nil: no native
	// parser reads the format, or ParseErr says why).
	Parsed   bool
	File     *obj.File
	ParseErr error
	// Fault: the mapping faulted under a step (a truncated file); Panic:
	// a step panicked on the sample's bytes.
	Fault bool
	Panic error
	// The steps after the parse, each nil until it has ended.
	Funcs *FuncMaps
	Xrefs *Xrefs
	Det   *Detected
}

// Step IDs. A step's ID is for good: tests, the Status page's links and
// the JSON report name steps by it.
const (
	StepSniff      = "file.sniff"
	StepDigests    = "file.digests"
	StepParse      = "structure.parse"
	StepRules      = "yara-x.rules"
	StepModules    = "yara-x.modules"
	StepNative     = "yara-x.native"
	StepMerged     = "strings.merged"
	StepFuncs      = "code.functions"
	StepXrefs      = "code.xrefs"
	StepRust       = "code.rust"
	StepHoods      = "code.neighborhoods"
	StepTables     = "code.tables"
	StepStack      = "code.stackstr"
	StepConsts     = "code.constants"
	StepBoiler     = "code.boilerplate"
	StepXor        = "code.xorscan"
	StepHidden     = "code.hidden"
	StepPrevalence = "corpus.prevalence"
	StepChaff      = "corpus.chaff"
	StepCapa       = "capa"
	StepStartup    = "startup"
)

// moduleFormats is the file format each YARA-X feature module reads.
// dotnet reads a PE that is a .NET assembly.
var moduleFormats = map[string][]string{
	"pe": {format.PE}, "dotnet": {format.PE}, "elf": {format.ELF},
	"macho": {format.MachO, format.MachOFat}, "dex": {format.DEX}, "lnk": {format.LNK},
}

// moduleWhat is what a file a module does not read is not.
var moduleWhat = map[string]string{
	"pe": "a PE", "dotnet": "a .NET assembly", "elf": "an ELF", "macho": "a Mach-O", "dex": "a DEX", "lnk": "a shell link",
}

// Steps is the ledger of f, in the order it is listed: by group
// (runlog.Groups), a step's parts after it.
func Steps(f Facts) []runlog.Step {
	b := &stepBuilder{f: f}
	b.file()
	b.structure()
	b.yara()
	b.strings()
	b.code()
	b.corpus()
	b.capaAndPlugins()
	b.startup()
	for i := range b.out {
		s := &b.out[i]
		if d, ok := f.Elapsed[s.ID]; ok && s.Elapsed == 0 {
			s.Elapsed = d
		}
		// A stopped open: what had not ended, and what ended on the
		// ctx's own error, was cut short. It did not fail.
		if f.Stopped != "" && (s.State == runlog.Running || s.State == runlog.Failed && ctxText(s.Why)) {
			s.State, s.Why, s.Counted = runlog.Partial, f.Stopped, false
		}
	}
	return b.out
}

type stepBuilder struct {
	f   Facts
	out []runlog.Step
	// stats is the store's strings by source, counted once the strings
	// slot has ended (nil until then).
	stats *session.StringStats
}

// strStats is the strings by source, nil while strx or a FLOSS install
// still runs.
func (b *stepBuilder) strStats() *session.StringStats {
	if b.f.Strings != nil || b.f.StringsLater {
		return b.f.Strings
	}
	if b.stats == nil && b.f.Store != nil && StringsEnded(b.f.Store, b.f.Routes) {
		if _, ok := b.f.Store.Status(adapters.SlotStrings); ok {
			st := b.f.Store.StringStats()
			b.stats = &st
		}
	}
	return b.stats
}

// StringSlots are the slots that send st's strings: the strings slot and
// every FLOSS install's, those the plan routes to an engine and those
// heard from, the strings slot first and the installs by name.
func StringSlots(st *session.Store, routes []engine.Route) []string {
	var out []string
	add := func(slot string) {
		if adapters.StringSlot(slot) && !slices.Contains(out, slot) {
			out = append(out, slot)
		}
	}
	for _, r := range routes {
		add(r.Slot)
	}
	if st != nil {
		for _, es := range st.Statuses() {
			add(es.Slot)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		return cmp.Or(cmp.Compare(btoi(a != adapters.SlotStrings), btoi(b != adapters.SlotStrings)), cmp.Compare(a, b))
	})
	return out
}

// StringsEnded reports whether every slot that sends st's strings has
// ended (done, failed or cancelled): what reads the strings of all the
// sources together (the stack strings' fold, the XOR scan's, the counts
// by source) waits for it. A slot the plan gives no engine (an install
// that does not read the file) has nothing to wait for.
func StringsEnded(st *session.Store, routes []engine.Route) bool {
	for _, r := range routes {
		if !adapters.StringSlot(r.Slot) || r.Gap != nil {
			continue
		}
		if es, ok := st.Status(r.Slot); !ok || !es.Ended() {
			return false
		}
	}
	for _, es := range st.Statuses() {
		if adapters.StringSlot(es.Slot) && !es.Ended() {
			return false
		}
	}
	return true
}

func (b *stepBuilder) add(s runlog.Step) { b.out = append(b.out, s) }

// status is the slot's status, and whether it was heard from.
func (b *stepBuilder) status(slot string) (session.EngineStatus, bool) {
	if b.f.Store == nil {
		return session.EngineStatus{}, false
	}
	return b.f.Store.Status(slot)
}

// planned reports whether the plan has slot (true with no plan: the
// caller did not say).
func (b *stepBuilder) planned(slot string) bool {
	if b.f.Routes == nil {
		return true
	}
	return slices.ContainsFunc(b.f.Routes, func(r engine.Route) bool { return r.Slot == slot })
}

// ctxText reports whether why is a ctx's error (or a step that says the
// detectors were stopped): what a stopped open leaves in a step.
func ctxText(why string) bool {
	return strings.Contains(why, context.DeadlineExceeded.Error()) || strings.Contains(why, context.Canceled.Error()) ||
		strings.Contains(why, "stopped before it ran")
}

// errText is err as one sentence a row can hold.
func errText(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

func (b *stepBuilder) file() {
	d := engine.Describe(b.f.Format)
	s := runlog.Step{ID: StepSniff, Group: runlog.GroupFile, Label: "sniff", State: runlog.OK, Why: fmt.Sprintf("%s, %s", d, sizeText(b.f.Size))}
	if b.f.Format.Format == "" || b.f.Format.Format == format.Unknown {
		s.Why = fmt.Sprintf("no format recognised (%s): read as raw bytes", sizeText(b.f.Size))
	}
	b.add(s)
	dg := runlog.Step{ID: StepDigests, Group: runlog.GroupFile, Label: "digests", State: runlog.Running, Why: "md5, sha1, sha256, TLSH"}
	switch {
	case b.f.Digests.Err != nil:
		dg.State, dg.Why = runlog.Failed, errText(b.f.Digests.Err)
	case b.f.Digests.Done:
		dg.State = runlog.OK
	}
	b.add(dg)
}

func sizeText(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

func (b *stepBuilder) structure() {
	c := b.f.Code
	s := runlog.Step{ID: StepParse, Group: runlog.GroupStructure, Label: "native parser", State: runlog.Running}
	switch {
	case c.Off:
		s.State, s.Why = runlog.Partial, "not asked for in this run"
	case c.Panic != nil:
		s.State, s.Why = runlog.Failed, errText(c.Panic)
	case c.Fault:
		s.State, s.Why = runlog.Failed, "the file could not be read to its end (truncated, or it changed on disk)"
	case !c.Parsed:
	case c.File == nil && (c.ParseErr == nil || errors.Is(c.ParseErr, parsers.ErrUnsupported)):
		s.State, s.Why = runlog.NA, "no native parser for "+engine.Describe(b.f.Format)+": no sections, functions or xrefs"
	case c.File == nil:
		s.State, s.Why = runlog.Failed, errText(c.ParseErr)
	default:
		s.State = runlog.OK
		s.Why = c.File.Format
		if c.File.Arch != "" {
			s.Why += " " + c.File.Arch
		}
		if n := len(c.File.Slices); n > 0 {
			s.Why += fmt.Sprintf(", %d slices", n)
		}
		if c.ParseErr != nil {
			s.State, s.Why = runlog.Partial, s.Why+": "+errText(c.ParseErr)
		}
		if len(c.File.Capped) > 0 {
			s.State, s.Why = runlog.Partial, s.Why+"; capped: "+strings.Join(c.File.Capped, ", ")
		}
	}
	b.add(s)
}

// slotStep is a routed engine slot's row from its status: running until
// its Done batch, failed with its error, partial with its gaps.
func (b *stepBuilder) slotStep(id, group, label, slot, unit string) (runlog.Step, session.EngineStatus, bool) {
	s := runlog.Step{ID: id, Group: group, Label: label, State: runlog.Running, Unit: unit}
	es, ok := b.status(slot)
	if !ok {
		if !b.planned(slot) {
			s.State, s.Why = runlog.Partial, "not asked for in this run"
		}
		return s, es, false
	}
	s.Impl, s.Version, s.Cached, s.Elapsed = es.Impl, es.Version, es.Cached, es.Elapsed
	var whys []string
	state := runlog.OK
	for _, g := range es.Gaps {
		switch {
		case g.Reason == evidence.GapUnsupported:
			state = runlog.NA
		case g.Reason == evidence.GapNotEnabled, g.Reason.Partial():
			if state != runlog.NA {
				state = runlog.Partial
			}
		}
		whys = append(whys, strings.TrimPrefix(g.String(), slot+": "))
	}
	switch {
	case es.Err != nil:
		state = runlog.Failed
		whys = append([]string{errText(es.Err)}, whys...)
	case es.Cancelled:
		state = runlog.Partial
		whys = append(whys, "cancelled part way")
	case !es.Done:
		state = runlog.Running
	}
	s.State, s.Why = state, strings.Join(whys, "; ")
	if state != runlog.NA {
		s.Count, s.Counted = es.Count, true
	}
	return s, es, true
}

// countFeatures counts the store's features by the first part of their
// path: "pe", "dotnet", "sb" (the native parsers' own).
func (b *stepBuilder) countFeatures() map[string]int {
	n := map[string]int{}
	if b.f.Store == nil {
		return n
	}
	// The features alone: a step never reads the strings for this.
	for _, e := range b.f.Store.Kind(evidence.KindFeature) {
		p, ok := strings.CutPrefix(e.Key, "feature:")
		if !ok {
			continue
		}
		if i := strings.IndexAny(p, ".="); i > 0 {
			p = p[:i]
		}
		n[p]++
	}
	return n
}

func (b *stepBuilder) yara() {
	rules, _, _ := b.slotStep(StepRules, runlog.GroupYARA, "rules (prod)", adapters.SlotYara, "matches")
	rules.Link = &runlog.Link{View: "rules"}
	b.add(rules)

	feat, es, heard := b.slotStep(StepModules, runlog.GroupYARA, "modules", adapters.SlotFeatures, "features")
	counts := b.countFeatures()
	fmtName := b.f.Format.Format
	// What failed in the features slot: the YARA-X modules (the native
	// features were sent first and stand), or the slot as a whole.
	noModules, featGaps := adapters.FeatureGaps(es.Gaps)
	viaYARA := heard && !noModules
	modErr, slotErr := adapters.ModulesError(es.Err), ""
	if es.Err != nil && modErr == "" {
		slotErr = errText(es.Err)
	}

	top := runlog.Step{ID: StepModules, Group: runlog.GroupYARA, Label: "modules", State: feat.State, Impl: es.Impl, Version: yarax.Version, Cached: feat.Cached, Elapsed: feat.Elapsed, Unit: "features"}
	switch {
	case !heard:
		top.Why = feat.Why
	case slotErr != "":
		top.State, top.Why = runlog.Failed, slotErr
	case !viaYARA:
		top.State, top.Why = runlog.Partial, "YARA-X's module outputs are not read in this build or pool: native parsers only"
	case modErr != "":
		top.State, top.Why = runlog.Failed, modErr
	default:
		top.State = runlog.OK
		top.Why = "read through " + moduleVia(b.f.Modules)
		if feat.State == runlog.Running {
			top.State = runlog.Running
		}
	}
	var parts []runlog.Step
	total := 0
	for _, m := range yarax.FeatureModules {
		p := runlog.Step{ID: StepModules + "." + m, Parent: StepModules, Group: runlog.GroupYARA, Label: m, Unit: "features",
			Link: &runlog.Link{View: "features", Prefix: m + "."}}
		n := counts[m]
		reads := slices.Contains(moduleFormats[m], fmtName)
		switch {
		case !reads:
			p.State, p.Why = runlog.NA, "not "+moduleWhat[m]
		case !heard:
			p.State, p.Why = feat.State, feat.Why // running, or not asked for
		case feat.State == runlog.Running && n == 0:
			p.State = runlog.Running
		case slotErr != "":
			p.State, p.Why = runlog.Failed, "the features run failed"
		case !viaYARA:
			p.State, p.Why = runlog.Partial, "not run: no module outputs in this build or pool"
		case modErr != "" && n == 0:
			p.State, p.Why = runlog.Failed, modErr
		case n == 0 && m == "dotnet":
			p.State, p.Why = runlog.NA, "not a .NET assembly"
		case n == 0:
			// The module reads the format and said nothing: it did not
			// take the file for one (a header it rejects).
			p.State, p.Why = runlog.Partial, "ran and gave no output: it does not take this file for "+moduleWhat[m]
		default:
			p.State, p.Count, p.Counted = runlog.OK, n, true
		}
		if p.State == runlog.Failed || p.State == runlog.Partial {
			if top.State == runlog.OK {
				top.State = p.State
			}
		}
		total += n
		parts = append(parts, p)
	}
	if heard && top.State != runlog.Running {
		top.Count, top.Counted = total, true
	}
	b.add(top)
	b.out = append(b.out, parts...)
	// The modules with no output of their own: there for rules to call.
	var plain []string
	for _, m := range rulesrc.ApprovedModules {
		if !slices.Contains(yarax.FeatureModules, m) {
			plain = append(plain, m)
		}
	}
	b.add(runlog.Step{ID: StepModules + ".plain", Parent: StepModules, Group: runlog.GroupYARA, Label: strings.Join(plain, " "),
		State: runlog.OK, Why: "for rules to call; no output of their own"})

	// The native parsers' features (sb.*) and the slot's own gaps: caps,
	// values too long for a key.
	nat := runlog.Step{ID: StepNative, Group: runlog.GroupYARA, Label: "native features", State: feat.State, Unit: "features",
		Link: &runlog.Link{View: "features", Prefix: "sb."}}
	switch {
	case !heard:
		nat.Why = feat.Why
	case slotErr != "":
		nat.State, nat.Why = runlog.Failed, slotErr
	default:
		nat.Count, nat.Counted = counts["sb"], feat.State != runlog.Running
		whys := featGaps
		nat.Why = strings.Join(whys, "; ")
		if es.Err != nil && nat.State == runlog.Failed { // the modules' failure is not the parsers'
			nat.State = runlog.OK
		}
		if len(whys) > 0 && nat.State == runlog.OK {
			nat.State = runlog.Partial
		}
		if len(whys) == 0 && nat.State == runlog.Partial {
			nat.State = runlog.OK
		}
		if nat.State == runlog.NA {
			nat.Counted = false
		}
	}
	b.add(nat)
}

func moduleVia(name string) string {
	switch name {
	case "capi":
		return "the YARA-X C API (in process)"
	case "dump":
		return "yr dump (a subprocess)"
	case "":
		return "YARA-X"
	}
	return name
}

// ended is an adapter's step s as its slot's run es left it: a step still
// running when the run is over never said how it ended.
func ended(s runlog.Step, es session.EngineStatus) runlog.Step {
	s.Cached = s.Cached || es.Cached
	if s.State != runlog.Running {
		return s
	}
	switch {
	case es.Done && es.Err != nil:
		s.State, s.Why = runlog.Failed, errText(es.Err)
	case es.Done:
		// A crash after the step was sent.
		s.State = runlog.Failed
	case es.Cancelled:
		s.State, s.Why = runlog.Partial, "cancelled part way"
	}
	return s
}

func (b *stepBuilder) strings() {
	// strx: the strings slot's, always.
	es, heard := b.status(adapters.SlotStrings)
	if i := slices.IndexFunc(es.Steps, func(s runlog.Step) bool { return s.ID == adapters.StepStrx }); i >= 0 {
		b.add(ended(es.Steps[i], es))
	} else {
		s := runlog.Step{ID: adapters.StepStrx, Group: runlog.GroupStrings, Label: "strx", State: runlog.Running, Impl: "strx", Unit: "strings",
			Link: &runlog.Link{View: "strings", Source: "strx"}}
		switch {
		case !heard && !b.planned(adapters.SlotStrings):
			s.State, s.Why = runlog.Partial, "not asked for in this run"
		case heard && es.Err != nil:
			s.State, s.Why = runlog.Failed, errText(es.Err)
		case heard && es.Cancelled && !es.Done:
			s.State, s.Why = runlog.Partial, "cancelled part way"
		case heard && es.Done:
			// A result cached before steps were kept: the strings are there.
			s.State, s.Cached, s.Why = runlog.OK, es.Cached, "from a result cached before run records were kept"
		}
		b.add(s)
	}
	// Every FLOSS install that is on, each a slot and a source of its own.
	n := 0
	for _, slot := range StringSlots(b.f.Store, b.f.Routes) {
		src, ok := adapters.FLOSSSlotSource(slot)
		if !ok {
			continue
		}
		n++
		b.floss(slot, src)
	}
	if n == 0 {
		why := cmp.Or(b.f.FLOSS, "no FLOSS install is switched on (Settings → FLOSS): nothing runs the code for the strings it builds")
		if !b.planned(adapters.SlotStrings) {
			why = "not asked for in this run"
		}
		b.add(adapters.NoFLOSSStep(why))
	}
	// What the sources found between them, counted from the store: one
	// row, whose numbers the report's strings table breaks down.
	m := runlog.Step{ID: StepMerged, Group: runlog.GroupStrings, Label: "merged", State: runlog.Running, Unit: "strings",
		Link: &runlog.Link{View: "strings"}}
	if st := b.strStats(); st != nil && heard && StringsEnded(b.f.Store, b.f.Routes) {
		m.State, m.Count, m.Counted = runlog.OK, st.Unique, true
		m.Why = fmt.Sprintf("each listed once: the sources found %d between them, %d of these by 2 or more", st.Found, st.Many)
		if es.Err != nil {
			m.State = runlog.Partial
		}
	}
	b.add(m)
}

// floss adds the steps of the FLOSS install in slot, whose source is
// src: what its adapter sent (the install's step, then its parts), or a
// step made from the slot's status when it sent none.
func (b *stepBuilder) floss(slot, src string) {
	es, heard := b.status(slot)
	top := adapters.FLOSSStep(src)
	own := slices.Clone(es.Steps)
	slices.SortStableFunc(own, func(x, y runlog.Step) int { return cmp.Compare(btoi(x.ID != top), btoi(y.ID != top)) })
	if len(own) > 0 && own[0].ID == top {
		for _, s := range own {
			b.add(ended(s, es))
		}
		return
	}
	s := runlog.Step{ID: top, Group: runlog.GroupStrings, Label: src, State: runlog.Running, Impl: "floss",
		Link: &runlog.Link{View: "strings", Source: src}}
	unsupported := slices.ContainsFunc(es.Gaps, func(g evidence.Gap) bool { return g.Reason == evidence.GapUnsupported })
	for _, r := range b.f.Routes {
		if r.Slot == slot && r.Gap != nil && r.Gap.Reason == evidence.GapUnsupported {
			unsupported = true
		}
	}
	switch {
	case unsupported:
		// The router's answer: the install does not cover the file.
		s.State = runlog.NA
		s.Why = "this FLOSS reads x86 and x86_64 PE, ELF and shellcode; this is " + engine.Describe(b.f.Format)
	case !heard && !b.planned(slot):
		s.State, s.Why = runlog.Partial, "not asked for in this run"
	case heard && es.Err != nil:
		s.State, s.Why = runlog.Failed, errText(es.Err)
	case heard && es.Cancelled && !es.Done:
		s.State, s.Why = runlog.Partial, "cancelled part way"
	case heard && es.Done:
		s.State, s.Cached, s.Why = runlog.Partial, es.Cached, "from a result cached before run records were kept: how it ran is not known"
	}
	b.add(s)
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// capped is state and why for a step that hit caps.
func capped(s *runlog.Step, caps []string) {
	if len(caps) == 0 {
		return
	}
	s.State = runlog.Partial
	why := "capped: " + strings.Join(caps, ", ")
	if s.Why != "" {
		why = s.Why + "; " + why
	}
	s.Why = why
}

func (b *stepBuilder) code() {
	c := b.f.Code
	// Why no code step can run, when none can.
	none, noneState := "", runlog.NA
	switch {
	case c.Off:
		none, noneState = "not asked for in this run", runlog.Partial
	case c.Panic != nil:
		none, noneState = errText(c.Panic), runlog.Failed
	case c.Fault:
		none, noneState = "the file could not be read to its end", runlog.Failed
	case c.Parsed && c.File == nil:
		none = "no native parse: " + engine.Describe(b.f.Format) + " has no code staticbench reads"
	}
	step := func(id, label, unit string) runlog.Step {
		s := runlog.Step{ID: id, Group: runlog.GroupCode, Label: label, State: runlog.Running, Unit: unit}
		if none != "" {
			s.State, s.Why = noneState, none
		}
		return s
	}

	fn := step(StepFuncs, "functions", "functions")
	if none == "" && c.Funcs != nil {
		fn.State, fn.Counted = runlog.OK, true
		var caps []string
		for _, m := range append([]*code.Model{c.Funcs.Model}, c.Funcs.Slices...) {
			if m != nil {
				fn.Count += len(m.Funcs)
				caps = append(caps, m.Capped...)
			}
		}
		switch {
		case c.Funcs.Err != nil && c.Funcs.Model == nil && len(c.Funcs.Slices) == 0:
			fn.State, fn.Why, fn.Counted = runlog.Failed, errText(c.Funcs.Err), false
		case len(c.Funcs.Slices) > 0:
			fn.Why = fmt.Sprintf("a map for each of %d slices", len(c.Funcs.Slices))
		case c.Funcs.Model != nil:
			// Functions are the ones whose extent the file states; a seed
			// is a start the views descend from on demand.
			fn.Why = fmt.Sprintf("with a stated extent; %d seeds to descend from", len(c.Funcs.Model.Seeds))
			if n := len(c.Funcs.Model.Slots); n > 0 {
				fn.Why += fmt.Sprintf(", %d import slots", n)
			}
		}
		capped(&fn, caps)
	}
	b.add(fn)

	xr := step(StepXrefs, "xrefs", "references")
	rust := step(StepRust, "rust crates", "crates")
	hoods := step(StepHoods, "string neighborhoods", "neighborhoods")
	tables := step(StepTables, "data tables", "tables")
	if none == "" && c.Xrefs != nil {
		x := c.Xrefs
		xr.State, xr.Counted = runlog.OK, true
		var caps []string
		idx := x.Slices
		if x.Index != nil {
			idx = append(idx, x.Index)
		}
		for _, i := range idx {
			if i != nil {
				xr.Count += len(i.Refs)
				caps = append(caps, i.Capped...)
			}
		}
		if x.Err != nil {
			xr.State, xr.Why = runlog.Failed, errText(x.Err)
			if len(idx) > 0 {
				xr.State = runlog.Partial
			}
		}
		capped(&xr, caps)

		rs := x.RustSlices
		if x.Rust != nil {
			rs = append(rs, x.Rust)
		}
		rust.State, rust.Why = runlog.NA, "not a Rust file"
		caps = nil
		crates := map[string]bool{}
		for _, r := range rs {
			if r == nil {
				continue
			}
			rust.State, rust.Why, rust.Counted = runlog.OK, "", true
			for _, cr := range r.Crates {
				crates[cr] = true
			}
			caps = append(caps, r.Capped...)
		}
		rust.Count = len(crates)
		capped(&rust, caps)

		hs := x.HoodSlices
		if x.Hoods != nil {
			hs = append(hs, x.Hoods)
		}
		hoods.State, hoods.Counted = runlog.OK, true
		caps = nil
		got := false
		for _, h := range hs {
			if h != nil {
				got = true
				hoods.Count += len(h.Hoods)
				caps = append(caps, h.Capped...)
			}
		}
		if !got && xr.State != runlog.OK {
			hoods.State, hoods.Counted, hoods.Why = runlog.Partial, false, "not built: it needs the xrefs"
		}
		capped(&hoods, caps)
		tables.State, tables.Counted, tables.Count = hoods.State, hoods.Counted, len(x.Tables)
		if tables.State != runlog.OK {
			tables.Why = hoods.Why
		}
	}
	b.add(xr)
	b.add(rust)
	b.add(hoods)
	b.add(tables)

	st := step(StepStack, "stack strings", "strings")
	st.Impl = "stackstr"
	st.Link = &runlog.Link{View: "strings", Source: "stackstr"}
	cs := step(StepConsts, "crypto constants", "constants")
	bo := step(StepBoiler, "boilerplate", "functions")
	if none == "" && c.Det != nil {
		d := c.Det
		switch {
		case !stackstr.Supports(c.File):
			st.State = runlog.NA
			st.Why = fmt.Sprintf("the detector reads %s; this is %s", stackstr.Arches, cmpArch(c.File))
		case d.Stack == nil:
			st.State, st.Why = runlog.Failed, "the detectors stopped before it ran (the file could not be read, or the open was closed)"
		default:
			st.State, st.Counted, st.Count = runlog.OK, true, len(d.Stack.Strings)
			if b.f.Stack.Done {
				st.Why = fmt.Sprintf("%d rows of their own · %d a string another source had too", b.f.Stack.Kept, b.f.Stack.Dup)
				// What the detector found beside its own scan: where the
				// code builds a string FLOSS saw at run time. Those are
				// stackstr's in the strings by source too.
				if ss := b.strStats(); ss != nil {
					for _, src := range ss.Sources {
						if placed := src.Found - b.f.Stack.Kept - b.f.Stack.Dup; src.Name == "stackstr" && placed > 0 {
							st.Why += fmt.Sprintf(" · %d of FLOSS's it placed in the code", placed)
						}
					}
				}
			}
			capped(&st, d.Stack.Capped)
		}
		if d.Consts == nil {
			cs.State, cs.Why = runlog.Failed, "the detectors stopped before it ran"
		} else {
			cs.State, cs.Counted, cs.Count = runlog.OK, true, len(d.Consts.Hits)
			capped(&cs, d.Consts.Capped)
		}
		switch {
		case d.Boiler == nil && len(d.BoilerSlices) == 0:
			bo.State, bo.Why = runlog.Failed, "the detectors stopped before it ran"
		default:
			bo.State, bo.Why = runlog.OK, "library and runtime functions marked, for the Functions view"
		}
	}
	b.add(st)
	b.add(cs)
	b.add(bo)

	// The scan for XOR-encoded addresses reads the bytes, not the code:
	// it runs on any file.
	xo := runlog.Step{ID: StepXor, Group: runlog.GroupCode, Label: "xor addresses", State: runlog.Running, Unit: "encoded addresses", Impl: SourceXorScan,
		Link: &runlog.Link{View: "strings", Source: SourceXorScan}}
	x := b.f.Xor
	switch {
	case c.Off:
		xo.State, xo.Why = runlog.Partial, "not asked for in this run"
	case x.TooLarge:
		xo.State, xo.Why = runlog.NA, fmt.Sprintf("over %d MiB: not scanned", XorScanMax>>20)
	case x.Err != nil:
		xo.State, xo.Why = runlog.Failed, errText(x.Err)
	case x.Done:
		xo.State, xo.Counted, xo.Count = runlog.OK, true, x.Hits
		if x.Hits > 0 {
			xo.Why = fmt.Sprintf("%d new rows in Strings; what else it found another source had too", x.New)
		}
	}
	b.add(xo)

	hi := runlog.Step{ID: StepHidden, Group: runlog.GroupCode, Label: "hidden characters", State: runlog.Running, Unit: "kinds",
		Link: &runlog.Link{View: "features", Prefix: "sb.hidden."}}
	switch {
	case b.f.Hidden.Err != nil:
		hi.State, hi.Why = runlog.Failed, errText(b.f.Hidden.Err)
	case b.f.Hidden.Done:
		hi.State, hi.Counted, hi.Count = runlog.OK, true, b.f.Hidden.Count
	}
	b.add(hi)
}

func cmpArch(f *obj.File) string {
	if f == nil || f.Arch == "" {
		return "another processor"
	}
	return f.Arch
}

func (b *stepBuilder) corpus() {
	p := runlog.Step{ID: StepPrevalence, Group: runlog.GroupCorpus, Label: "prevalence", State: runlog.Running, Unit: "keys"}
	l := b.f.Prevalence
	switch {
	case !l.Have:
		p.State, p.Why = runlog.Partial, "no corpus index is open: nothing says how common a key is"
	case l.Err != nil:
		p.State, p.Why = runlog.Failed, errText(l.Err)
	case l.Done:
		p.State, p.Counted, p.Count = runlog.OK, true, l.Asked
		p.Why = "looked up in the corpus index"
	}
	b.add(p)
	ch := runlog.Step{ID: StepChaff, Group: runlog.GroupCorpus, Label: "chaff filter", State: runlog.Running, Unit: "strings"}
	l = b.f.Chaff
	switch {
	case !l.Have:
		// A home with no chaff build is a new home, not a file that was
		// read short: n/a, so it does not mark every file's Status.
		ch.State, ch.Why = runlog.NA, "no chaff build: no string has a goodware verdict. It is built from a goodware corpus (staticbench chaff build)"
	case l.Err != nil:
		ch.State, ch.Why = runlog.Failed, errText(l.Err)
	case l.Done:
		ch.State, ch.Counted, ch.Count = runlog.OK, true, l.Asked
		ch.Why = "scored against goodware"
	}
	b.add(ch)
}

// startup is the app's own step: how many things it could not set up as
// it started, and one part for each. None is a count of zero on a step
// that ran.
func (b *stepBuilder) startup() {
	top := runlog.Step{ID: StepStartup, Group: runlog.GroupStartup, Label: "startup", State: runlog.OK,
		Counted: true, Count: len(b.f.Startup), Unit: "warnings", Why: "everything the app sets up as it starts is in use"}
	if len(b.f.Startup) > 0 {
		top.State, top.Why = runlog.Partial, "the app runs without what is listed here"
	}
	b.add(top)
	for i, n := range b.f.Startup {
		b.add(runlog.Step{ID: StepStartup + "." + strconv.Itoa(i+1), Parent: StepStartup, Group: runlog.GroupStartup,
			Label: n.What, State: runlog.Partial, Why: n.Why})
	}
}

func (b *stepBuilder) capaAndPlugins() {
	ca := runlog.Step{ID: StepCapa, Group: runlog.GroupCapa, Label: "capa", State: runlog.NA,
		Why: "not built: this staticbench does not run capa yet"}
	if es, ok := b.status(adapters.SlotCapa); ok && !slices.ContainsFunc(es.Gaps, func(g evidence.Gap) bool { return g.Reason == evidence.GapNotEnabled }) {
		ca, _, _ = b.slotStep(StepCapa, runlog.GroupCapa, "capa", adapters.SlotCapa, "matches")
	}
	b.add(ca)
	var slots []string
	for _, r := range b.f.Routes {
		if strings.HasPrefix(r.Slot, "plugin.") {
			slots = append(slots, r.Slot)
		}
	}
	if b.f.Store != nil {
		for _, es := range b.f.Store.Statuses() {
			if strings.HasPrefix(es.Slot, "plugin.") && !slices.Contains(slots, es.Slot) {
				slots = append(slots, es.Slot)
			}
		}
	}
	for _, slot := range slots {
		s, _, _ := b.slotStep(slot, runlog.GroupPlugins, strings.TrimPrefix(slot, "plugin."), slot, "features")
		s.Link = &runlog.Link{View: "features", Prefix: slot + "."}
		b.add(s)
	}
}
