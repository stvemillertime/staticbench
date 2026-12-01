package tui

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/session"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/evlist"
)

// Evidence filter profiles in the shell.
// Each view that takes a profile (the Evidence
// panel, the Strings view) filters through a profile.Lens of its own,
// shared by every sample tab: config.toml [views.<view>] picks its
// starting profile and sort. The Evidence panel has a lens for each of
// its YARA-X, CAPA and FEATURES sections: all
// three start from [views.evidence], and each is picked on its own
// heading. A click on a profile's chip (a section's heading, the Strings
// view's chip row) steps to the next profile, as "] P" does for the
// section under the cursor; "%" lists them in the palette. That chip is
// the section's one filter control: no
// checkboxes under it. Nothing filters the panel as a whole: the one
// whole-panel row is the search ("/"), which is not a filter. The
// "evidence" lens itself only orders the panel's STRINGS.

// Profiles configure filter profiles for New.
type Profiles struct {
	Set *profile.Set // nil: the built-ins
	// Dir is profiles/ under the staticbench home, where ":profile save"
	// writes; "" cannot save.
	Dir    string
	Config config.File
	// Problems are load warnings (bad profile files, config.toml keys);
	// the first frame's status bar mentions them.
	Problems []string
}

// LoadProfiles reads profiles/*.toml and config.toml under paths (before
// the UI starts: a few small files).
func LoadProfiles(paths config.Paths) *Profiles {
	set := profile.LoadDir(paths.Profiles)
	cfg, warn, err := config.ReadFile(paths.Config)
	p := &Profiles{Set: set, Dir: paths.Profiles, Config: cfg}
	p.Problems = append(append(p.Problems, set.Problems...), warn...)
	if err != nil {
		p.Problems = append(p.Problems, err.Error())
	}
	return p
}

type profileState struct {
	set      *profile.Set
	dir      string
	lenses   map[string]*profile.Lens
	problems []string
}

func (a *App) initProfiles(opts *Profiles) {
	if opts == nil {
		opts = &Profiles{}
	}
	ps := profileState{set: opts.Set, dir: opts.Dir, lenses: map[string]*profile.Lens{}, problems: opts.Problems}
	if ps.set == nil {
		ps.set = profile.NewSet()
	}
	def, _ := ps.set.Get(profile.DefaultID)
	for _, view := range config.ProfileViews {
		vc := opts.Config.View(view)
		p := def
		if vc.Profile != "" {
			if q, ok := ps.set.Get(vc.Profile); ok {
				p = q
			} else {
				ps.problems = append(ps.problems, fmt.Sprintf("config.toml: [views.%s] profile %q not found; using %s", view, vc.Profile, def.ID))
			}
		}
		l, err := profile.NewLens(p, vc.Sort)
		if err != nil {
			ps.problems = append(ps.problems, fmt.Sprintf("config.toml: [views.%s] sort: %v", view, err))
			if l, err = profile.NewLens(p, nil); err != nil {
				l, _ = profile.NewLens(def, nil)
			}
		}
		ps.lenses[view] = l
		if view == "evidence" {
			for _, k := range evlist.ProfiledKinds() {
				sl := *l // the same profile and sort; a lens replaces what it compiles, never writes in place
				if !p.For(k) {
					_ = sl.Use(def) // a strings-only profile is not a section's
				}
				ps.lenses[evlist.LensNameOf(k)] = &sl
			}
		}
	}
	a.prof = ps
	if n := len(ps.problems); n > 0 {
		first, _, _ := strings.Cut(ps.problems[0], "\n") // a filter error's caret lines go to stderr only
		a.status = "profiles: " + first
		if n > 1 {
			a.status += fmt.Sprintf(" (+%d more)", n-1)
		}
	}
}

// lens is the named lens ("evidence", "evidence.yara"…).
func (a *App) lens(name string) *profile.Lens { return a.prof.lenses[name] }

// ProfileLens exposes a view's lens (tests, benchmarks).
func (a *App) ProfileLens(name string) *profile.Lens { return a.lens(name) }

// featuresLens is the FEATURES section's lens: the Structure view's
// found regions follow it too.
var featuresLens = evlist.LensNameOf(evidence.KindFeature)

// evLens is the Evidence panel's lens for a section's kind: its own for
// YARA-X, CAPA and FEATURES, and for the strings the one that orders
// them.
func (a *App) evLens(k evidence.Kind) *profile.Lens {
	if name := evlist.LensNameOf(k); name != "" {
		return a.lens(name)
	}
	return a.lens("evidence")
}

// lensTarget is the lens a profile command applies to: the one args
// names, the one whose chip was clicked, else the target view's (the
// Evidence panel's is its cursor's section's). A view with no profile
// leaves it to the Evidence panel. The lens is nil where there is none:
// the cursor is in the panel's STRINGS section.
func (a *App) lensTarget(args Args) (string, *profile.Lens) {
	if args.Lens != "" {
		return args.Lens, a.lens(args.Lens)
	}
	if p := a.panels[a.target(args)]; p != nil {
		if v, ok := p.view().(views.ProfileChips); ok && args.Point {
			if name, ok := v.ProfileAt(views.Point{X: args.X, Y: args.Y}); ok {
				return name, a.lens(name)
			}
		}
		if v, ok := p.view().(views.Profiled); ok {
			return v.LensName(), a.lens(v.LensName())
		}
	}
	if a.evPanel != nil {
		return a.evPanel.LensName(), a.lens(a.evPanel.LensName())
	}
	return featuresLens, a.lens(featuresLens)
}

// noLens is what a profile command says where no profile filters.
const noLens = "strings have no profile: their one filter is their chip, all, uncommon or no goodware (] P steps it)"

func lensLabel(name string) string {
	for _, k := range evlist.ProfiledKinds() {
		if evlist.LensNameOf(k) == name {
			return evlist.SectionTitle(k)
		}
	}
	return "Evidence"
}

// lensKind is the kind of evidence the named lens filters.
func lensKind(name string) (evidence.Kind, bool) {
	for _, k := range evlist.ProfiledKinds() {
		if evlist.LensNameOf(k) == name {
			return k, true
		}
	}
	return 0, false
}

// profilesFor are the profiles the named lens offers: the ones that can
// list its kind of evidence: a strings-only profile (kind == string) on
// FEATURES would only empty the section.
func (a *App) profilesFor(name string) []*profile.Profile {
	list := a.prof.set.List()
	k, ok := lensKind(name)
	if !ok {
		return list
	}
	out := make([]*profile.Profile, 0, len(list))
	for _, p := range list {
		if p.For(k) && !slices.ContainsFunc(out, func(q *profile.Profile) bool { return q.SameFor(p, k) }) {
			out = append(out, p)
		}
	}
	return out
}

// sectionLens reports whether name is one of the Evidence panel's
// section lenses.
func sectionLens(name string) bool { return strings.HasPrefix(name, "evidence.") }

// profileEnv is what the tab's profile queries read: its sample and case.
func (t *sampleTab) profileEnv() *profile.Env {
	if t.env == nil {
		t.env = &profile.Env{Carted: t.carted}
	}
	t.env.Buffer = evidence.BufferID{}
	if t.ev != nil {
		t.env.Buffer = t.ev.Buffer()
	}
	return t.env
}

// frozenEnv is profileEnv as a copy a job may read: the case's carted
// keys as they are now.
func (t *sampleTab) frozenEnv() *profile.Env {
	env := *t.profileEnv()
	carted := map[string]bool{}
	if t.cs.kase != nil {
		t.cartKeys()
		for k, fs := range t.cs.keys {
			if len(fs) > 0 {
				carted[k] = true
			}
		}
	}
	env.Carted = func(key string) bool { return carted[key] }
	return &env
}

// hiddenNote is ", 23 hidden" for the status bar.
func (a *App) hiddenNote() string {
	if a.evPanel == nil {
		return ""
	}
	n, revealed := a.evPanel.Hidden()
	switch {
	case n == 0:
		return ""
	case revealed:
		return fmt.Sprintf(" · %s hidden, shown dimmed", views.Commas(n))
	}
	return fmt.Sprintf(" · %s hidden (H shows)", views.Commas(n))
}

// --- commands ---

func profileCommands() []Command {
	use := []Binding{
		{Keys: []string{"] P"}, Args: Args{Step: 1}, Title: "Next filter of the section under the cursor", Short: "Next filter"},
		{Keys: []string{"[ P"}, Args: Args{Step: -1}, Title: "Previous filter of the section under the cursor", Short: "Previous filter"},
	}
	return []Command{
		{
			ID: "profile.pick", Title: "List the filter profiles in the palette…",
			Bindings: []Binding{{Keys: []string{"%"}, Title: "List the filters of the section under the cursor… (%)", Short: "List the filters"}},
			Run:      (*App).cmdProfilePick,
		},
		{
			ID: "profile.use", Title: "Use filter profile",
			Bindings: use,
			Run:      (*App).cmdProfileUse,
		},
		{
			ID: "evidence.reveal", Title: "Show or hide the evidence the profile hides (the section under the cursor)",
			Bindings: []Binding{{Keys: []string{"H"}, Short: "Show or hide the section's hidden"}},
			Run:      (*App).cmdReveal,
		},
		{
			ID: "evidence.clear", Title: "Evidence: put the section under the cursor back to its profile (drops :filter, hides its hidden rows again)",
			Bindings: []Binding{{Keys: []string{"\\ \\"}, Short: "Clear the section's filters"}},
			Run:      (*App).cmdEvClear,
		},
		{
			ID: "evidence.search.clear", Title: "Search: clear it (this view's, else the Evidence list's)",
			Bindings: []Binding{{Keys: []string{"\\ s"}, Short: "Clear the search"}},
			Run:      (*App).cmdSearchClear,
		},
		{
			ID: "profile.save", Title: "Save as a new profile…",
			Bindings: []Binding{{Keys: []string{"g s"}, Title: "Save as a new profile… (:profile save <name>)"}},
			Run:      (*App).cmdProfileSave,
		},
		{
			ID: "profile.filter", Title: "Edit the profile's filter…",
			Bindings: []Binding{{Keys: []string{"g f"}, Title: "Edit the profile's filter… (:filter <expr>)"}},
			Run:      (*App).cmdProfileFilter,
		},
		{
			ID: "profile.hide", Title: "Hide this evidence via the profile",
			Bindings: []Binding{{Keys: []string{"g h"}}},
			Run:      (*App).cmdProfileHide,
		},
	}
}

func (a *App) cmdProfilePick(Args) tea.Cmd {
	a.openPalette("%")
	return nil
}

func (a *App) cmdProfileUse(args Args) tea.Cmd {
	name, l := a.lensTarget(args)
	if name == views.StringsLens {
		return a.cmdStrFilter(args)
	}
	if l == nil {
		a.status = noLens
		return nil
	}
	if args.Point {
		// A click on a heading's chip puts the cursor on that heading:
		// the keys then step the same section.
		pt := views.Point{X: args.X, Y: args.Y}
		if v, ok := a.panels[a.target(args)].view().(views.ProfileChips); ok {
			if _, hit := v.ProfileAt(pt); hit {
				if m, ok := v.(views.Navigator); ok {
					m.MoveTo(pt)
				}
			}
		}
	}
	var p *profile.Profile
	if args.Name != "" {
		q, ok := a.prof.set.Get(args.Name)
		if !ok {
			a.status = fmt.Sprintf("no profile %q (%% lists them)", args.Name)
			return nil
		}
		if k, ok := lensKind(name); ok && !q.For(k) {
			a.status = fmt.Sprintf("profile %s lists no %s: it is not one of %s's", q.ID, k, lensLabel(name))
			return nil
		}
		p = q
	} else {
		list := a.profilesFor(name)
		if len(list) == 0 {
			return nil
		}
		i := 0
		for j, q := range list {
			if q.ID == l.Profile().ID {
				i = j
			}
		}
		step := args.Step
		if step == 0 {
			step = 1
		}
		p = list[((i+step)%len(list)+len(list))%len(list)]
	}
	if err := l.Use(p); err != nil {
		a.status = fmt.Sprintf("profile %s: %v", p.ID, err)
		return nil
	}
	a.status = fmt.Sprintf("%s: profile %s", lensLabel(name), p.ID)
	if k, ok := lensKind(name); ok && sectionLens(name) {
		a.status = fmt.Sprintf("%s: %s", lensLabel(name), p.LabelFor(k))
	}
	// The default's description is about rule sets: on CAPA and FEATURES,
	// where it reads "all", it would say what it does not do.
	if k, ok := lensKind(name); p.Description != "" && (!ok || p.LabelFor(k) == p.Label()) {
		a.status += " · " + p.Description
	}
	if sectionLens(name) {
		a.status += a.hiddenNote()
	}
	return nil
}

// evAt is the Evidence panel a command acts in, with its cursor in the
// section the command is for: the clicked row's when args is a click.
func (a *App) evAt(args Args) *evlist.View {
	v := a.evPanel
	if args.Point {
		if p := a.panels[a.target(args)]; p != nil {
			if c, ok := p.view().(*evlist.View); ok {
				v = c
			}
		}
		if v != nil {
			v.MoveTo(views.Point{X: args.X, Y: args.Y})
		}
	}
	return v
}

// noSection is what a section's command says with the cursor on a
// derived buffer's rows.
const noSection = "the cursor is in no section: put it in YARA-X, CAPA, FEATURES or STRINGS"

// cmdReveal shows, dimmed, what the profile of the section under the
// cursor (or of the "N hidden" clicked) hides, or hides it again.
func (a *App) cmdReveal(args Args) tea.Cmd {
	if a.evPanel == nil {
		a.status = "no sample open"
		return nil
	}
	v := a.evAt(args)
	k, ok := v.CursorKind()
	if !ok {
		a.status = noSection
		return nil
	}
	title := evlist.SectionTitle(k)
	n, on := v.ToggleReveal()
	switch {
	case n == 0:
		a.status = title + ": its profile hides nothing"
	case on:
		a.status = fmt.Sprintf("%s: %s hidden by its profile, shown dimmed (H hides them)", title, views.Commas(n))
	default:
		a.status = fmt.Sprintf("%s: %s hidden by its profile", title, views.Commas(n))
	}
	return nil
}

// --- the STRINGS section's filter, and evidence.clear ---

const noChaffBuild = "no chaff filter is built (staticbench chaff build), so nothing says which strings goodware has"

func canEvClear(a *App, args Args) (bool, string) {
	if ok, why := canSample(a, args); !ok {
		return false, why
	}
	if a.evPanel == nil || !a.evPanel.Filtered() {
		return false, "nothing to clear: the section under the cursor is at its profile's own"
	}
	return true, ""
}

func canSearchClear(a *App, args Args) (bool, string) {
	if ok, why := canSample(a, args); !ok {
		return false, why
	}
	if a.searchToClear(args) == nil {
		return false, "the search is empty"
	}
	return true, ""
}

// searchToClear is the search `\ s` empties: the target panel's when
// it holds text, else the Evidence panel's.
func (a *App) searchToClear(args Args) views.Filterer {
	if p := a.panels[a.target(args)]; p != nil {
		if f, ok := p.view().(views.Filterer); ok && f.Filter() != "" {
			return f
		}
	}
	if a.evPanel != nil && a.evPanel.Filter() != "" {
		return a.evPanel
	}
	return nil
}

// cmdSearchClear empties a search, and nothing else: every section's
// filters and every chip stay as they are.
func (a *App) cmdSearchClear(args Args) tea.Cmd {
	f := a.searchToClear(args)
	if ok, why := canSearchClear(a, args); !ok || f == nil {
		a.status = why
		return nil
	}
	if a.filter != nil && a.filter.v == f {
		a.filter = nil // the search being typed
	}
	f.SetFilter("", false)
	a.status = "search cleared"
	return nil
}

// cmdStrFilter is profile.use on the strings' filter, from the Evidence
// panel's STRINGS section or the Strings view (one setting, read by
// both): its chip steps the Hide choices as a
// profile chip steps profiles, or picks the
// one named. "no goodware" is
// stepped over, and refused by name, when no chaff filter is built: it
// would hide every string.
func (a *App) cmdStrFilter(args Args) tea.Cmd {
	if ok, why := canSample(a, args); !ok {
		a.status = why
		return nil
	}
	if args.Point {
		// A click on the section's heading puts the cursor there: the keys
		// then step it too. The Strings view's chip is not a row.
		if p := a.panels[a.target(args)]; p != nil {
			if _, ok := p.view().(*evlist.View); ok {
				a.evAt(args)
			}
		}
	}
	h := a.strFilt.Hide.Step(args.Step, a.chaffOn)
	if args.Name != "" {
		var ok bool
		if h, ok = views.HideByID(args.Name); !ok {
			a.status = fmt.Sprintf("STRINGS has no filter %q: all, uncommon or no-goodware", args.Name)
			return nil
		}
		if h == views.NoGoodware && !a.chaffOn {
			a.status = noChaffBuild
			return nil
		}
	}
	a.strFilt.Hide = h
	a.status = "STRINGS: " + h.Label()
	switch {
	case h == views.ShowAll:
		a.status += " · every string (what is common in goodware is dimmed)"
	case h == views.NoGoodware:
		a.status += " · only strings no goodware file has"
	case !a.chaffOn:
		// Without a build only FLOSS's tags say what is common: the chip
		// says so, as the Strings view's chaff chip once did.
		a.status += " · no chaff filter is built (staticbench chaff build): only what FLOSS tags as noise is left out"
	default:
		a.status += " · strings common in goodware left out"
	}
	return nil
}

// cmdEvClear puts the section under the cursor back to its profile's
// own: its :filter dropped and its hidden evidence hidden again; for
// STRINGS its hide at the default. The other sections and the search stay
// as they are.
func (a *App) cmdEvClear(args Args) tea.Cmd {
	if ok, why := canEvClear(a, args); !ok {
		a.status = why
		return nil
	}
	v := a.evAt(args)
	k, ok := v.CursorKind()
	if !ok {
		a.status = noSection
		return nil
	}
	if k == evidence.KindString {
		a.strFilt = views.StringFilters{}
	} else if l := a.evLens(k); l != nil {
		if err := l.Use(l.Profile()); err != nil {
			a.status = fmt.Sprintf("profile %s: %v", l.Profile().ID, err)
			return nil
		}
	}
	v.ClearOwn()
	a.status = evlist.SectionTitle(k) + ": back to " + a.evLens(k).Profile().LabelFor(k)
	if k == evidence.KindString {
		a.status = "STRINGS: back to " + (views.StringFilters{}).Hide.Label()
	}
	return nil
}

// profileSavedMsg is a ":profile save" write's result.
type profileSavedMsg struct {
	lens string
	p    *profile.Profile
	path string
	err  error
}

func (a *App) cmdProfileSave(args Args) tea.Cmd {
	if args.Name == "" {
		a.openPalette(":profile save ")
		return nil
	}
	name, l := a.lensTarget(args)
	if l == nil {
		a.status = noLens
		return nil
	}
	p, err := l.Snapshot(args.Name)
	if err != nil {
		a.status = "profile save: " + err.Error()
		return nil
	}
	if a.prof.dir == "" {
		a.status = "profile save: no staticbench home, profiles cannot be saved"
		return nil
	}
	dir := a.prof.dir
	a.status = "saving profile " + p.ID + "…"
	return func() tea.Msg {
		path, err := profile.Save(dir, p)
		return profileSavedMsg{lens: name, p: p, path: path, err: err}
	}
}

func (a *App) applyProfileSaved(m profileSavedMsg) {
	if m.err != nil {
		a.status = "profile save: " + m.err.Error()
		return
	}
	m.p.Path = m.path
	a.prof.set.Put(m.p)
	if l := a.lens(m.lens); l != nil {
		_ = l.Use(m.p)
	}
	a.status = fmt.Sprintf("saved profile %s (profiles/%s.toml); %s uses it", m.p.ID, m.p.ID, lensLabel(m.lens))
}

func (a *App) cmdProfileFilter(args Args) tea.Cmd {
	name, l := a.lensTarget(args)
	if l == nil {
		a.status = noLens
		return nil
	}
	if args.Step < 0 {
		_ = l.SetFilter("")
		a.status = fmt.Sprintf("%s: filter back to %s's", lensLabel(name), l.Profile().ID)
		return nil
	}
	if args.Name == "" {
		a.openPalette(":filter " + l.FilterText())
		return nil
	}
	if err := l.SetFilter(args.Name); err != nil {
		a.status = "filter: " + err.Error()
		return nil
	}
	a.status = fmt.Sprintf("%s: filter %s", lensLabel(name), l.FilterText())
	if sectionLens(name) {
		a.status += a.hiddenNote()
	}
	return nil
}

func (a *App) cmdProfileHide(args Args) tea.Cmd {
	v, ok := viewOf[views.EvidenceCursor](a, args)
	if !ok {
		return nil
	}
	if args.Point {
		if m, ok := v.(views.Navigator); ok {
			m.MoveTo(views.Point{X: args.X, Y: args.Y})
		}
	}
	key, ok := v.CursorKey()
	if !ok {
		a.status = "no evidence under the cursor"
		return nil
	}
	name, l := a.lensTarget(args)
	if l == nil {
		a.status = noLens
		return nil
	}
	if err := l.Hide(key); err != nil {
		a.status = "hide: " + err.Error()
		return nil
	}
	a.status = fmt.Sprintf("%s: hid %s via the profile (:filter shows the clause)", lensLabel(name), truncKey(key))
	return nil
}

func truncKey(k string) string {
	if len(k) > 48 {
		return k[:47] + "…"
	}
	return k
}

// --- palette ---

// profileEntries are the "%" entries: one per profile, the active one
// marked.
func (a *App) profileEntries() []PaletteEntry {
	name, l := a.lensTarget(Args{})
	out := make([]PaletteEntry, 0, 12)
	// Each section's profile steps from the palette, wherever the cursor is.
	for _, k := range evlist.ProfiledKinds() {
		if sl := a.evLens(k); sl != nil {
			out = append(out, PaletteEntry{Command: "profile.use", Title: fmt.Sprintf("Evidence: next filter for %s (now %s)", evlist.SectionTitle(k), sl.LabelFor(k)),
				Args: Args{Step: 1, Lens: evlist.LensNameOf(k)}, Profile: true})
		}
	}
	out = append(out, PaletteEntry{Command: "profile.use", Title: fmt.Sprintf("Evidence: next filter for STRINGS (now %s)", a.strFilt.Hide.Label()),
		Args: Args{Step: 1, Lens: views.StringsLens}, Profile: true})
	if name == views.StringsLens {
		for _, h := range views.Hides() {
			title := "Filter for STRINGS: " + h.Label()
			if h == a.strFilt.Hide {
				title += " (active)"
			}
			out = append(out, PaletteEntry{Command: "profile.use", Title: title, Args: Args{Name: h.ID(), Lens: views.StringsLens}, Profile: true})
		}
		return out
	}
	if l == nil {
		return out
	}
	k, kok := lensKind(name)
	for _, p := range a.profilesFor(name) {
		// A section's entries say "Filter for", as STRINGS's do; the
		// Strings view's are its profiles.
		what := "Profile for "
		if sectionLens(name) {
			what = "Filter for "
		}
		title := what + lensLabel(name) + ": " + p.ID
		if lab := p.LabelFor(k); kok && sectionLens(name) && lab != p.ID {
			title = what + lensLabel(name) + ": " + lab + " (" + p.ID + ")"
		}
		if p.Description != "" && (!kok || p.LabelFor(k) == p.Label()) {
			title += " · " + p.Description
		}
		if l != nil && l.Profile().ID == p.ID {
			title += " (active)"
		}
		out = append(out, PaletteEntry{Command: "profile.use", Title: title, Args: Args{Name: p.ID}, Profile: true})
	}
	return out
}

// evidenceEntries are the "@" entries: every evidence key of the active
// sample, built when "@" is first typed.
func (a *App) evidenceEntries() []PaletteEntry {
	if a.ev == nil {
		return nil
	}
	out := make([]PaletteEntry, 0, a.ev.Len())
	var sc session.Scratch
	a.ev.Each(&sc, func(e *session.Entry) bool {
		title := evidenceTitle(e)
		if a.evPanel != nil && !a.evPanel.Keeps(e) {
			title += " (hidden)"
		}
		key := e.Key
		if e.Kind == evidence.KindString {
			key = strings.Clone(key) // in sc's room
		}
		out = append(out, PaletteEntry{Command: "jump.to", Title: title, Args: Args{Key: key}})
		return true
	})
	return out
}

func evidenceTitle(e *session.Entry) string {
	switch e.Kind {
	case evidence.KindString:
		return "@string " + evidenceCrumb(e)
	case evidence.KindFeature:
		return "@" + termsafe.Line(strings.TrimPrefix(e.Key, "feature:")) // a value's C1 and bidi controls shown
	case evidence.KindRegion:
		return "@" + e.Key
	}
	return "@" + e.Key
}

// profileGoto resolves ":profile …" and ":filter …" queries; ok is false
// for any other goto query.
func (a *App) profileGoto(target string) ([]paletteItem, bool) {
	word, rest, _ := strings.Cut(target, " ")
	rest = strings.TrimSpace(rest)
	switch strings.ToLower(word) {
	case "filter":
		return a.filterItems(rest), true
	case "recipe", "recipes":
		return a.recipeGoto(rest), true
	case "password":
		return a.passwordItems(rest), true
	case "library", "lib":
		return []paletteItem{{PaletteEntry: PaletteEntry{Command: "library.open", Title: "Open the detection library (L)"}, runnable: true}}, true
	case "profile":
	default:
		return nil, false
	}
	sub, arg, _ := strings.Cut(rest, " ")
	if strings.ToLower(sub) == "save" {
		arg = strings.TrimSpace(arg)
		_, l := a.lensTarget(Args{})
		switch {
		case l == nil:
			return []paletteItem{hintItem("profile save: " + noLens)}, true
		case arg == "":
			return []paletteItem{hintItem("profile save <name>: the profile plus its chips, to profiles/<name>.toml")}, true
		case !profile.ValidID(arg):
			return []paletteItem{hintItem(fmt.Sprintf("profile save: %q: use letters, digits, . _ -", arg))}, true
		case a.prof.dir == "":
			return []paletteItem{hintItem("profile save: no staticbench home, profiles cannot be saved")}, true
		}
		verb := "Save"
		if p, ok := a.prof.set.Get(arg); ok && !p.Builtin {
			verb = "Overwrite"
		}
		title := fmt.Sprintf("%s profiles/%s.toml from %s", verb, arg, l.Title())
		return []paletteItem{{PaletteEntry: PaletteEntry{Command: "profile.save", Title: title, Args: Args{Name: arg}}, runnable: true}}, true
	}
	// ":profile <name>": the matching profiles.
	var out []paletteItem
	for i, e := range a.profileEntries() {
		if e.Args.Name == "" {
			continue // a section's "next filter profile": not a profile's name
		}
		_, id, _ := strings.Cut(e.Title, ": ") // "Profile for FEATURES: rare-mal · …"
		if s, ok := fuzzy(rest, id); ok {
			out = append(out, paletteItem{PaletteEntry: e, runnable: true, score: s, order: i})
		}
	}
	if len(out) == 0 {
		out = append(out, hintItem(fmt.Sprintf("profile: none matches %q (:profile save %s creates it)", rest, rest)))
	}
	return out, true
}

// filterItems is ":filter <expr>": the parse error with its column, or
// the filter with how much it would show.
func (a *App) filterItems(expr string) []paletteItem {
	name, l := a.lensTarget(Args{})
	if l == nil {
		return []paletteItem{hintItem("filter: " + noLens)}
	}
	if expr == "" {
		return []paletteItem{
			{PaletteEntry: PaletteEntry{Command: "profile.filter", Title: fmt.Sprintf("Reset the filter to %s's: %s", l.Profile().ID, orAll(l.Profile().Filter)), Args: Args{Step: -1}}, runnable: true},
			hintItem("filter: type an expression (good == 0 and mal <= 20)"),
		}
	}
	f, err := profile.Compile(expr)
	if err != nil {
		return []paletteItem{hintItem("filter: " + err.Error())}
	}
	title := fmt.Sprintf("Filter %s: %s", lensLabel(name), orAll(f.String()))
	if a.ev != nil {
		env, n := a.profileEnv(), 0
		var sc session.Scratch
		a.ev.Each(&sc, func(e *session.Entry) bool {
			if f.Match(e, env) {
				n++
			}
			return true
		})
		title += fmt.Sprintf(" · %s of %s match", views.Commas(n), views.Commas(a.ev.Len()))
	}
	return []paletteItem{{PaletteEntry: PaletteEntry{Command: "profile.filter", Title: title, Args: Args{Name: f.String()}}, runnable: true}}
}

func orAll(s string) string {
	if s == "" {
		return "(everything)"
	}
	return s
}
