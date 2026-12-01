package tui

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/code/boiler"
	"staticbench/internal/code/cryptoconst"
	"staticbench/internal/code/region"
	"staticbench/internal/code/stackstr"
	"staticbench/internal/deadline"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/session"
	"staticbench/internal/theme"
	"staticbench/internal/triage"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/hex"
)

// Region classification and quick detectors.
//
// The regions job classifies the file's blocks (code, data, packed,
// payload, padding) as soon as the structure job has parsed it, and the
// hex view's Map column draws the result as a strip over the whole file
// with entropy shading and rule hits. ] r / [ r step through
// the regions; a click on the strip moves the cursor there.
//
// The detectors job runs after the xrefs job, over the same seeded and
// crate-labelled model applyXrefs installs: stack strings, crypto
// and hashing constants linked to their functions through the xrefs,
// and boilerplate functions. Stack strings become
// KindString Evidence keyed like the strings engine's, applied once the
// strings slot has settled so FLOSS's own stack strings win; constants
// become region:const:<sha256> Evidence. Neither is indexed. The Fns view
// collapses boilerplate into one row per group; g z shows it again.

// detState is a tab's detector results.
type detState struct {
	regions     *region.Map
	regionsDone bool

	done   bool // the detectors job landed
	stack  *stackstr.Result
	consts *cryptoconst.Result
	// constEv is the constants as Evidence, built in the job; stackEv the
	// stack strings, built when applied (they depend on the store).
	constEv      []evidence.Evidence
	boiler       *boiler.Result
	boilerSlices []*boiler.Result
	// funcLabels names the functions the stack strings sit in.
	funcLabels map[uint64]string
	// image is the sample as triage.StackEvidence reads it for the
	// decoded strings (triage.Image).
	image triage.Image

	constApplied *session.Store
	stackApplied *session.Store
	stackKept    int // stack strings applied to the store
	stackDup     int // FLOSS found them too: they get the run's span, no new string

	showBoiler bool // the Fns view lists boilerplate functions one by one

	strip stripCache
}

// stripCache is the Map column's rows, rebuilt when the rows, the
// regions or the store change.
type stripCache struct {
	n       int
	regions *region.Map
	store   *session.Store
	evLen   int
	changes session.Changes
	rows    []hex.MapRow
}

// --- the regions job ---

type regionsMsg struct {
	ID  evidence.BufferID
	Map *region.Map
}

// startRegions classifies the sample's regions as its own job, started by
// the structure job (file is nil when no native parser knows the format).
func startRegions(ctx context.Context, b *bus.Bus, id evidence.BufferID, data []byte, file *obj.File) {
	b.Go(ctx, "regions", func(jctx context.Context, publish func(tea.Msg)) error {
		m := classifyRegions(id, data, file)
		if err := jctx.Err(); err != nil {
			return err
		}
		publish(m)
		return nil
	})
}

func classifyRegions(id evidence.BufferID, data []byte, file *obj.File) regionsMsg {
	var m *region.Map
	if gerr := buffer.Guard(func() { m = region.Classify(data, file) }); gerr != nil {
		m = nil // a truncated mapping: no strip, as for any engine fault
	}
	return regionsMsg{ID: id, Map: m}
}

func (a *App) applyRegions(m regionsMsg) {
	t := a.tabOf(m.ID)
	if t == nil {
		return
	}
	t.det.regions, t.det.regionsDone = m.Map, true
	t.det.strip = stripCache{}
}

// --- the detectors job ---

type detectMsg struct {
	ID evidence.BufferID
	triage.Detected
}

// startDetectors runs the quick detectors as their own job, after the
// xrefs job has published the index they link through.
func startDetectors(ctx context.Context, b *bus.Bus, fm funcMapMsg, xm xrefMsg, data []byte, file *obj.File) {
	b.Go(ctx, "detectors", func(jctx context.Context, publish func(tea.Msg)) error {
		sctx, cancel := deadline.Sample(jctx, 0) // What was found by then
		defer cancel()
		m := detect(sctx, fm, xm, data, file)
		if err := jctx.Err(); err != nil {
			return err
		}
		publish(m)
		return nil
	})
}

// detect is the detectors job's work (triage.Detect).
func detect(ctx context.Context, fm funcMapMsg, xm xrefMsg, data []byte, file *obj.File) detectMsg {
	return detectMsg{ID: fm.ID, Detected: triage.Detect(ctx, fm.ID, fm.FuncMaps, xm.Xrefs, data, file)}
}

func (a *App) applyDetect(m detectMsg) {
	t := a.tabOf(m.ID)
	if t == nil {
		return
	}
	t.det.done = true
	det := m.Detected
	t.led.det = &det
	t.det.stack, t.det.consts, t.det.constEv = m.Stack, m.Consts, m.ConstEv
	t.det.boiler, t.det.boilerSlices = m.Boiler, m.BoilerSlices
	t.det.funcLabels, t.det.image = m.FuncLabels, m.Image
	t.det.constApplied, t.det.stackApplied = nil, nil
	t.hood.rank = hoodRank{ver: t.hood.rank.ver} // the ranking collapses boilerplate now
	a.applyDetectorEvidence(t)
	if t == a.sampleTab && a.status == "" {
		a.status = t.detSummary()
	}
}

// detSummary is the status line's account of the detectors.
func (t *sampleTab) detSummary() string {
	var parts []string
	if t.det.stack != nil {
		parts = append(parts, fmt.Sprintf("%d stack strings", len(t.det.stack.Strings)))
	}
	if t.det.consts != nil {
		parts = append(parts, fmt.Sprintf("%d crypto constants", len(t.det.consts.Hits)))
	}
	if n := t.boilerLen(); n > 0 {
		parts = append(parts, fmt.Sprintf("%d boilerplate functions", n))
	}
	if len(parts) == 0 {
		return ""
	}
	return "detectors: " + strings.Join(parts, ", ")
}

func (t *sampleTab) boilerLen() int {
	n := t.det.boiler.Len()
	for _, b := range t.det.boilerSlices {
		n += b.Len()
	}
	return n
}

// boilerOf is the boilerplate group of slice's function at start.
func (t *sampleTab) boilerOf(slice int, start uint64) boiler.Group {
	if slice < 0 {
		return t.det.boiler.Of(start)
	}
	if slice < len(t.det.boilerSlices) {
		return t.det.boilerSlices[slice].Of(start)
	}
	return boiler.None
}

// applyDetectorEvidence feeds the constants to t's store once per store,
// and the stack strings once strx and every FLOSS install have settled
// (so FLOSS's stack strings, when one ran, are there to add the run's
// span to).
func (a *App) applyDetectorEvidence(t *sampleTab) {
	if t.ev == nil || !t.det.done {
		return
	}
	id := t.ev.Buffer()
	if t.det.constApplied != t.ev {
		t.det.constApplied = t.ev
		if len(t.det.constEv) > 0 {
			a.applyEvidence(triage.CodeBatch(id, triage.SlotDetectors, triage.Rebuffer(t.det.constEv, id)))
		}
	}
	if t.det.stackApplied != t.ev && a.stringsSettled(t) {
		t.det.stackApplied = t.ev
		ev := a.stackEvidence(t, id)
		if len(ev) > 0 {
			a.applyEvidence(triage.CodeBatch(id, triage.SlotDetectors, ev))
		}
		a.startHidden(t) // the stack strings were what it waited for
	}
}

// stringsSettled: every source of strings routed for t has ended, strx
// and each FLOSS install. What reads all the
// sources' strings together waits for it: the stack strings' fold, the
// XOR scan's.
func (a *App) stringsSettled(t *sampleTab) bool {
	if a.eng == nil {
		return true
	}
	if slices.Contains(t.slots, adapters.SlotStrings) && t.flossFor != t.ev {
		return false // the installs are not started yet
	}
	for _, slot := range t.slots {
		if !adapters.StringSlot(slot) {
			continue
		}
		if st, ok := t.ev.Status(slot); !ok || !st.Ended() {
			return false
		}
	}
	return true
}

// stackEvidence is the stack strings as string Evidence for t's store
// (triage.StackEvidence); it counts those kept and those FLOSS already had.
func (a *App) stackEvidence(t *sampleTab, id evidence.BufferID) []evidence.Evidence {
	ev, kept, dup := triage.StackEvidence(t.ev, &triage.Detected{Stack: t.det.stack, FuncLabels: t.det.funcLabels, Image: t.det.image}, id)
	t.det.stackKept, t.det.stackDup = kept, dup
	return ev
}

// --- the Map column ---

// regionGlyph draws a class in the strip.
func regionGlyph(c region.Class) (string, theme.Role) {
	switch c {
	case region.Code:
		return "██", theme.RegionCode
	case region.Data:
		return "░░", theme.RegionData
	case region.Packed:
		return "▒▒", theme.RegionPacked
	case region.Payload:
		return "▓▓", theme.RegionPayload
	}
	return "··", theme.Dim
}

// mapper is the hex view's strip source for t.
type mapper struct{ t *sampleTab }

func (m mapper) MapLegend() []hex.MapLegend {
	var out []hex.MapLegend
	for _, c := range []region.Class{region.Code, region.Data, region.Packed, region.Payload} {
		g, r := regionGlyph(c)
		out = append(out, hex.MapLegend{Glyph: g, Role: r, Text: c.String()})
	}
	return append(out,
		hex.MapLegend{Glyph: "█", Role: theme.EntropyHigh, Text: "ent≥7.2"},
		hex.MapLegend{Glyph: "y", Role: theme.Yara, Text: "yara"},
		hex.MapLegend{Glyph: "c", Role: theme.Capa, Text: "capa"},
		hex.MapLegend{Glyph: "k", Role: theme.Region, Text: "constant"})
}

// MapRows is the strip for n rows, cached until the rows, the regions or
// the store change.
func (m mapper) MapRows(n int) []hex.MapRow {
	t := m.t
	rm := t.det.regions
	if rm == nil || rm.Size == 0 || n <= 0 {
		return nil
	}
	c := &t.det.strip
	var evLen int
	var ch session.Changes
	if t.ev != nil {
		evLen, ch = t.ev.Len(), t.ev.Changes()
	}
	if c.rows != nil && c.n == n && c.regions == rm && c.store == t.ev && c.evLen == evLen && c.changes == ch {
		return c.rows
	}
	*c = stripCache{n: n, regions: rm, store: t.ev, evLen: evLen, changes: ch, rows: stripRows(rm, t.ev, n)}
	return c.rows
}

// stripRows cuts the file into n rows and says what each holds.
func stripRows(rm *region.Map, ev *session.Store, n int) []hex.MapRow {
	size := rm.Size
	n = int(min(int64(n), size))
	rows := make([]hex.MapRow, n)
	for i := range rows {
		lo, hi := int64(i)*size/int64(n), int64(i+1)*size/int64(n)
		rows[i] = hex.MapRow{Off: lo, End: max(hi, lo+1)}
	}
	// Classes, sections and entropy from the regions and blocks.
	for i := range rows {
		r := &rows[i]
		var by [5]int64
		j := sort.Search(len(rm.Regions), func(k int) bool { return rm.Regions[k].End > r.Off })
		for ; j < len(rm.Regions) && rm.Regions[j].Off < r.End; j++ {
			g := rm.Regions[j]
			by[g.Class] += min(g.End, r.End) - max(g.Off, r.Off)
		}
		cls := region.Pad
		span := r.End - r.Off
		for _, k := range []region.Class{region.Payload, region.Packed, region.Code} {
			if by[k]*4 >= span {
				cls = k
				break
			}
		}
		if cls == region.Pad {
			best := int64(-1)
			for _, k := range []region.Class{region.Data, region.Code, region.Packed, region.Payload, region.Pad} {
				if by[k] > best {
					best, cls = by[k], k
				}
			}
		}
		r.Glyph, r.Role = regionGlyph(cls)
		b := sort.Search(len(rm.Blocks), func(k int) bool { return rm.Blocks[k].End() > r.Off })
		for ; b < len(rm.Blocks) && rm.Blocks[b].Off < r.End; b++ {
			r.Entropy = max(r.Entropy, rm.Blocks[b].Entropy)
		}
		if s, ok := rm.SectionAt(r.Off); ok {
			r.Label = stripLabel(s.Name)
		}
	}
	if ev != nil {
		mark := func(spans []evidence.Span, hit byte, role theme.Role, prio int, have []int) {
			for _, sp := range spans {
				if sp.Length <= 0 || sp.Offset < 0 || sp.Offset >= size {
					continue
				}
				i := int(sp.Offset * int64(n) / size)
				if i < n && have[i] < prio {
					have[i] = prio
					rows[i].Hit, rows[i].HitRole = hit, role
				}
			}
		}
		have := make([]int, n)
		for _, e := range ev.Kind(evidence.KindRegion) {
			if strings.HasPrefix(e.Key, "region:const:") {
				mark(e.Spans, 'k', theme.Region, 1, have)
			}
		}
		for _, e := range ev.Kind(evidence.KindCapaRule) {
			mark(e.Spans, 'c', theme.Capa, 2, have)
			for _, ch := range e.Children {
				mark(ch.Spans, 'c', theme.Capa, 2, have)
			}
		}
		for _, e := range ev.Kind(evidence.KindYaraRule) {
			mark(e.Spans, 'y', theme.Yara, 3, have)
			for _, ch := range e.Children {
				mark(ch.Spans, 'y', theme.Yara, 3, have)
			}
		}
	}
	return rows
}

// stripLabel is a section name in four cells: ".rdata" → "rdat",
// "__text" → "text", "overlay" → "ovly".
func stripLabel(name string) string {
	switch name {
	case "header":
		return "hdr"
	case "overlay":
		return "ovly"
	}
	n := strings.TrimLeft(name, "._")
	if n == "" {
		n = name
	}
	if len(n) > 4 {
		n = n[:4]
	}
	return n
}

// --- commands ---

// cmdRegionStep is region.step (] r / [ r): the cursor goes to the next
// or previous region whose class differs, as a jump.
func (a *App) cmdRegionStep(args Args) tea.Cmd {
	t := a.sampleTab
	if t.buf == nil {
		a.status = "no sample open"
		return nil
	}
	rm := t.det.regions
	if rm == nil {
		if t.det.regionsDone {
			a.status = "no regions for this sample"
		} else {
			a.status = "regions: still classifying"
		}
		return nil
	}
	off := int64(0)
	if loc, ok := a.panels[a.target(args)].view().(views.Locator); ok {
		if o, _, ok := loc.CursorSpan(); ok {
			off = o
		}
	} else if t.hexView != nil {
		off = int64(t.hexView.Cursor())
	}
	var r region.Region
	var ok bool
	if args.Step < 0 {
		r, ok = rm.Prev(off)
	} else {
		r, ok = rm.Next(off)
	}
	if !ok {
		a.status = "regions: no more regions that way"
		return nil
	}
	a.jumpHex(r.Off, 1)
	a.focusHex()
	a.status = regionStatus(r)
	return nil
}

// focusHex makes the hex view the center's active view.
func (a *App) focusHex() {
	p := a.panels[PanelCenter]
	if p == nil {
		return
	}
	if i := slices.Index(p.Views, views.View(a.hexView)); i >= 0 {
		p.Active = i
	}
}

func regionStatus(r region.Region) string {
	return fmt.Sprintf("region: %s in %s, %#x–%#x (%s)", r.Class, r.Section, r.Off, r.End, r.Why)
}

// cmdBoilerToggle is code.boiler (g z): the Fns view shows boilerplate
// functions one by one, or collapses them again.
func (a *App) cmdBoilerToggle(Args) tea.Cmd {
	t := a.sampleTab
	if t.buf == nil {
		a.status = "no sample open"
		return nil
	}
	if !t.det.done {
		a.status = "boilerplate: the detectors are still running"
		return nil
	}
	t.det.showBoiler = !t.det.showBoiler
	t.hood.rank = hoodRank{ver: t.hood.rank.ver}
	n := t.boilerLen()
	if t.det.showBoiler {
		a.status = fmt.Sprintf("boilerplate shown: %d functions listed one by one (g z collapses them)", n)
	} else {
		a.status = fmt.Sprintf("boilerplate collapsed: %d functions in one row per group (g z shows them)", n)
	}
	if t.hood.shown {
		a.showHoods(t)
	}
	return nil
}

// hasRegions: the tab has a region map (menus).
func hasRegions(a *App, _ layout.ID) bool {
	return a.sampleTab != nil && a.det.regions != nil && len(a.det.regions.Regions) > 0
}

// hasBoiler: the tab's detectors found boilerplate (menus).
func hasBoiler(a *App, _ layout.ID) bool {
	return a.sampleTab != nil && a.boilerLen() > 0
}

func detectorCommands() []Command {
	return []Command{
		{
			ID: "region.step", Title: "Region",
			Bindings: []Binding{
				{Keys: []string{"] r"}, Args: Args{Step: 1}, Title: "Next region: the next block of another class (code, data, packed, payload)"},
				{Keys: []string{"[ r"}, Args: Args{Step: -1}, Title: "Previous region"},
			},
			Run: (*App).cmdRegionStep,
		},
		{
			ID: "code.boiler", Title: "Show or collapse boilerplate functions",
			Bindings: []Binding{{Keys: []string{"g z"}, Short: "Show or collapse boilerplate", Title: "Boilerplate: show the Go/Rust runtime, library and CRT functions one by one, or collapse them"}},
			Run:      (*App).cmdBoilerToggle,
		},
	}
}
