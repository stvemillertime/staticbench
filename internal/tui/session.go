package tui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/buffer"
	"staticbench/internal/bus"
	"staticbench/internal/chaff"
	"staticbench/internal/deadline"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/internal/parsers/obj"
	"staticbench/internal/triage"
	"staticbench/internal/tui/views/structure"
)

// Session is the open samples: the App showing them (one tab each), the
// bus feeding it, and the mapped buffers they share.
type Session struct {
	App     *App
	Bus     *bus.Bus
	Buffer  *evidence.Buffer   // the first sample's
	Buffers []*evidence.Buffer // every sample's, in tab order
	Chaff   *chaff.Filter      // nil without a chaff build; the session closes it
}

// OpenSample opens one sample (OpenSamples with one path).
func OpenSample(ctx context.Context, path string, opts Options) (*Session, error) {
	return OpenSamples(ctx, []string{path}, opts)
}

// OpenSamples maps each path, hashes it (sync sha256 as the BufferID, or a
// provisional ID over buffer.ProvisionalThreshold), sniffs it and opens it
// in its own tab; the first is active. Each tab's digests and structure
// jobs and its strings slot start at once (one scheduler group per tab);
// the other engine slots start after the first frame (firstPaintMsg). The
// bus queues their messages until the program attaches, so no full-file
// pass runs before the first frame. opts.Buffer, Provisional and Path are
// filled in from the first path. Strings come from the engines' strings
// slot into each tab's store; with opts.Engines nil, StringsOnly runs
// native strings alone. With opts.Chaff, each new string is scored by a
// chaff job; the session owns the filter from here on and closes it, even
// when opening fails. A provisional sample starts its engines once its
// sha256 is known. A path whose sha256 is already open is skipped (the
// status bar says so).
func OpenSamples(ctx context.Context, paths []string, opts Options) (*Session, error) {
	closeChaff := func() {
		if opts.Chaff != nil {
			_ = opts.Chaff.Close()
		}
	}
	var (
		bufs    []*evidence.Buffer
		prov    []bool
		kept    []string // the paths of bufs
		skipped []string
	)
	fail := func(err error) (*Session, error) {
		for _, b := range bufs {
			_ = b.Close()
		}
		closeChaff()
		return nil, err
	}
	for _, p := range paths {
		buf, provisional, err := buffer.OpenView(p)
		if err != nil {
			return fail(err)
		}
		if !provisional && slices.ContainsFunc(bufs, func(b *evidence.Buffer) bool { return b.ID == buf.ID }) {
			skipped = append(skipped, p)
			_ = buf.Close()
			continue
		}
		bufs, prov, kept = append(bufs, buf), append(prov, provisional), append(kept, p)
	}
	if opts.Engines == nil {
		opts.Engines = StringsOnly()
	}
	// With no path the app starts on the empty workbench:
	// the Open… picker, the detection library and the settings work there.
	if len(bufs) > 0 {
		opts.Buffer, opts.Provisional, opts.Path = bufs[0], prov[0], kept[0]
	}
	a, err := New(opts)
	if err != nil {
		return fail(err)
	}
	for i := 1; i < len(bufs); i++ {
		a.addTab(bufs[i], prov[i], kept[i])
	}
	if len(bufs) > 0 {
		a.switchTab(0)
	}
	// The recent files, with these added (the first one newest); read and
	// written here, before the UI goroutine starts, as the cases are.
	if opts.Recent != nil {
		now := a.now()
		add := make([]RecentFile, 0, len(bufs))
		for i := len(bufs) - 1; i >= 0; i-- {
			f := RecentFile{Path: kept[i], Format: formatName(bufs[i].Format), Opened: now}
			if abs, err := filepath.Abs(kept[i]); err == nil {
				f.Path = abs
			}
			if !prov[i] {
				f.SHA256 = bufs[i].ID.String()
			}
			add = append(add, f)
		}
		a.recents, _ = opts.Recent.AddAll(add) // an unwritable list only costs the picker its RECENT section
	}
	// Cases are read here, before the UI goroutine starts (a provisional
	// sample's once its sha256 lands).
	for i, t := range a.samples[:len(bufs)] {
		if !prov[i] {
			c, err := loadCase(opts.Cases, t.buf.ID)
			a.applyCase(t, c, err, false)
		}
	}
	b := bus.New(ctx)
	var scorer bus.Scorer
	if opts.Chaff != nil {
		scorer = opts.Chaff // never a typed nil
	}
	a.eng = startEngines(ctx, opts.Engines, b, scorer)
	a.ctx, a.bus = ctx, b
	for _, t := range a.allTabs() { // made before the session's context was known
		if t.tabCancel != nil {
			context.AfterFunc(ctx, t.tabCancel)
		}
	}
	if a.probes.svc != nil {
		a.probes.svc.Start(ctx, b.Publish)
	}
	a.gen = a.eng.baseline()
	for i, t := range a.samples[:len(bufs)] {
		b.Digests(ctxOf(t), t.buf, prov[i])
		startStructure(ctxOf(t), b, t.buf, a.carveDeps())
		a.loadDerived(t)
		a.analyze(t)
		a.queued = append(a.queued, a.indexOpened(t)) // a file no corpus holds joins the index
	}
	// The watched corpora are walked on a timer whose first tick is
	// sweepEvery in, never at the open: a sweep of the real
	// goodware corpus took 14 s of CPU beside the open's own jobs.
	// Settings' button sweeps now.
	a.queued = append(a.queued, a.sweepTick())
	if len(skipped) > 0 {
		a.status = fmt.Sprintf("already open, skipped: %s", strings.Join(skipped, ", "))
	}
	var first *evidence.Buffer
	if len(bufs) > 0 {
		first = bufs[0]
	}
	return &Session{App: a, Bus: b, Buffer: first, Buffers: bufs, Chaff: opts.Chaff}, nil
}

// structureMsg carries the Structure view's tree for buffer ID, or the
// reason there is none.
type structureMsg struct {
	ID   evidence.BufferID
	Root *structure.Node
	Msg  string
	// File is the native parse the tree was built from, shared with the
	// App for typed goto targets and breadcrumbs (nil when there is none).
	File *obj.File
	// Doc is the document, container or raw-buffer parse the tree was
	// built from (parsers.Document), when the sample is not an object
	// file; File is nil then.
	Doc *obj.File
	// Err is the native parse's error (parsers.ErrUnsupported: no native
	// parser reads the format) and Fault says the mapping faulted under
	// the tree's build: the ledger's parse step.
	Err   error
	Fault bool
}

// startStructure parses the sample with the native parsers as a job and
// publishes the Structure view's tree. A malformed file still gets the
// partial tree (its anomalies are in it); a format with no native parser
// (a DEX, an empty buffer) gets a message.
//
// ctx is the tab's (ADR 0001); the jobs this one starts take it too.
func startStructure(ctx context.Context, b *bus.Bus, buf *evidence.Buffer, cd carveDeps) {
	id, data, f := buf.ID, buf.Data, buf.Format.Format
	b.Go(ctx, "structure", func(jctx context.Context, publish func(tea.Msg)) error {
		// The parse stops at the sample's deadline: the
		// tree is what it read by then, marked Capped "deadline".
		sctx, cancel := deadline.Sample(jctx, 0)
		defer cancel()
		file, err := parsers.ParseCtx(sctx, data)
		perr := err // the native parse's own: a document's parse is not the ledger's
		if jctx.Err() != nil {
			return jctx.Err()
		}
		startRegions(ctx, b, id, data, file)
		if file == nil && errors.Is(err, parsers.ErrUnsupported) {
			// Not an object file: a document, a container, a shell link
			// or a raw buffer. It has a tree and features
			// and no code, so the App's file stays nil and nothing of
			// the code model starts. The carver gets its overlay.
			doc, derr := parsers.DocumentCtx(sctx, data)
			startCarve(ctx, b, id, data, doc, cd)
			if doc != nil {
				root, gerr := structure.Build(doc, data, adapters.FoldPath)
				if gerr != nil {
					publish(structureMsg{ID: id, Msg: "not parsed: " + gerr.Error(), Err: perr, Fault: true})
					return nil //nolint:nilerr // reported in the view
				}
				publish(structureMsg{ID: id, Root: root, Doc: doc, Err: perr})
				return nil
			}
			err = derr
		} else {
			startCarve(ctx, b, id, data, file, cd) // the carver needs only the parse (its overlay and resources)
		}
		if file == nil {
			msg := fmt.Sprintf("no native parser for %s", cmpOr(f, "this format"))
			if err != nil && !errors.Is(err, parsers.ErrUnsupported) {
				msg = "not parsed: " + err.Error()
			}
			publish(structureMsg{ID: id, Msg: msg, Err: perr})
			return nil
		}
		root, gerr := structure.Build(file, data, adapters.FoldPath)
		if gerr != nil { // the mapping faulted: say so in the view, not as a job failure
			publish(structureMsg{ID: id, Msg: "not parsed: " + gerr.Error(), Err: perr, Fault: true})
			return nil //nolint:nilerr // reported in the view
		}
		publish(structureMsg{ID: id, Root: root, File: file, Err: perr})
		startFuncMap(ctx, b, id, data, file)
		return nil
	})
}

// funcMapMsg carries buffer ID's code model (function ranges, seeds and
// import slots), or why there is none.
type funcMapMsg struct {
	ID evidence.BufferID
	triage.FuncMaps
}

// startFuncMap builds the function map and seed list from the native
// parse as its own job, started by
// the structure job once the parse has landed, so it runs in the
// background after the first frame and never on the UI goroutine.
func startFuncMap(ctx context.Context, b *bus.Bus, id evidence.BufferID, data []byte, file *obj.File) {
	b.Go(ctx, "funcmap", func(jctx context.Context, publish func(tea.Msg)) error {
		// At the sample's deadline the map is an error the views show,
		// not a job that never says.
		sctx, cancel := deadline.Sample(jctx, 0)
		defer cancel()
		msg := funcMapMsg{ID: id, FuncMaps: triage.BuildFuncMaps(sctx, data, file)}
		if jctx.Err() != nil {
			return jctx.Err()
		}
		publish(msg)
		startXrefs(ctx, b, msg, data, file)
		return nil
	})
}

func cmpOr(s, def string) string {
	if s == "" || s == "unknown" {
		return def
	}
	return s
}

// Run runs the program until it quits, writes the cases with unsaved
// changes, then stops the jobs and unmaps the buffer and the chaff
// filter (in that order: jobs read the mappings).
func (s *Session) Run(ctx context.Context, opts ...tea.ProgramOption) error {
	err := Run(ctx, s.App, s.Bus, opts...)
	s.App.FlushUI()
	return errors.Join(err, s.App.FlushCases(), s.unmap())
}

// Close writes unsaved cases, stops the jobs and unmaps the buffer
// without running a program (tests and benchmarks that drive the App
// directly).
func (s *Session) Close() error {
	s.App.FlushUI()
	err := s.App.FlushCases()
	s.Bus.Close()
	return errors.Join(err, s.unmap())
}

// unmap stops the engines (their jobs read the mappings), then unmaps the
// buffers and the chaff filter.
func (s *Session) unmap() error {
	if s.App.probes.svc != nil {
		s.App.probes.svc.Close() // its scans map store files, not these buffers
	}
	if s.App.eng != nil {
		s.App.eng.stop(s.App.allTabs())
	}
	// The view plugins read the buffers too: their calls are given up on
	// and a read that is copying bytes is finished first.
	for _, t := range s.App.allTabs() {
		s.App.pluginTabClosed(t)
	}
	// Then each tab's own work, commands included: a command still
	// copying from a mapping finishes before it is unmapped, and one not
	// started yet does not start. A tab whose work does not
	// end in time keeps its mapping: the process unmaps it as it exits.
	busy := map[*evidence.Buffer]bool{}
	for _, t := range s.App.allTabs() {
		if t.tabCancel != nil {
			t.tabCancel()
		}
		if t.tabJobs != nil && !t.tabJobs.CloseWithin(retireWait) && t.buf != nil {
			busy[t.buf] = true
		}
	}
	var err error
	for _, b := range append(slices.Clone(s.Buffers), s.App.opened...) {
		if !busy[b] {
			err = errors.Join(err, b.Close())
		}
	}
	if s.Chaff != nil {
		err = errors.Join(err, s.Chaff.Close())
	}
	return err
}
