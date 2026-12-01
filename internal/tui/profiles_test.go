package tui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/config"
	"staticbench/internal/evidence"
	"staticbench/internal/profile"
	"staticbench/internal/tui/views"
	"staticbench/internal/tui/views/evlist"
	"staticbench/internal/tui/views/structure"
)

// withProfiles swaps the fixture's pinned profiles for p (nil: the
// built-ins, default sort) and redraws.
func withProfiles(a *App, p *Profiles) *App {
	a.initProfiles(p)
	a.Render()
	return a
}

// evRows are the Evidence panel's content lines (chip row first).
func evRows(a *App) []string {
	er, _ := a.Layout().Rect(PanelEvidence)
	var out []string
	for _, l := range plain(a)[er.Y+1 : er.Y+er.H-1] {
		r := []rune(l)
		if len(r) >= er.X+er.W {
			out = append(out, strings.TrimRight(string(r[er.X+1:er.X+er.W-1]), " ┃"))
		}
	}
	return out
}

func evText(a *App) string { return strings.Join(evRows(a), "\n") }

// ruleOrder is the YARA-X section's rule names, top to bottom.
func ruleOrder(a *App) string {
	var out []string
	for _, l := range evRows(a) {
		if f := strings.Fields(l); len(f) > 0 && strings.HasPrefix(strings.TrimLeft(f[0], "●"), "SB_") {
			out = append(out, strings.TrimLeft(f[0], "●"))
		}
	}
	return strings.Join(out, ",")
}

func TestProfileDefaultSort(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 98, 22, nil), nil)
	// good asc, mal asc: SB_Condition (in no corpus file), SB_Loader (5 mal), SB_Stale (12).
	if got := ruleOrder(a); got != "SB_Condition,SB_Loader,SB_Stale" {
		t.Errorf("default sort: %s", got)
	}
	// The title is the panel's name alone: each section's heading has its profile.
	if !strings.Contains(plain(a)[2], "─ Evidence ─") || !strings.Contains(evText(a), "YARA-X  [all]") || !strings.HasPrefix(evRows(a)[0], "/ search") || strings.Contains(evText(a), "[ ]") {
		t.Errorf("title or checkboxes:\n%s", ansiPlain(a))
	}
	// n follows the panel's order.
	press(a, "n")
	if selKey(a) != "yara:prod/SB_Condition" {
		t.Errorf("n: %s", selKey(a))
	}
	// A view sort from config.toml wins.
	withProfiles(a, &Profiles{Config: config.File{Views: map[string]config.ViewConfig{"evidence": {Sort: []string{"mal desc"}}}}})
	if got := ruleOrder(a); got != "SB_Stale,SB_Loader,SB_Condition" {
		t.Errorf("mal desc: %s", got)
	}
}

func TestProfileSwitch(t *testing.T) {
	// A profile of the analyst's that lists strings alone.
	only := &profile.Profile{ID: "only-strings", Filter: "kind == string", Sort: []string{"offset asc"}}
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 160, 48, nil), &Profiles{Set: profile.NewSet(only)})
	press(a, "%")
	if !a.PaletteOpen() || a.palette.query != "%" {
		t.Fatal("% did not open the profile list")
	}
	var titles []string
	for _, it := range a.palette.items {
		titles = append(titles, it.Title)
	}
	titles = titles[len(evlist.ProfiledKinds())+1:] // after the four "next filter for …" (STRINGS's too)
	// only-strings lists only strings: it is not offered for a section.
	if slices.ContainsFunc(titles, func(s string) bool { return strings.Contains(s, "only-strings") }) {
		t.Errorf("a strings-only profile is offered for YARA-X: %q", titles)
	}
	// Nor is "in cart": the cart takes no rule's match.
	if len(titles) != len(profile.Builtins())-1 || slices.ContainsFunc(titles, func(s string) bool { return strings.Contains(s, "in cart") }) || !strings.Contains(titles[0], "default") || !strings.HasSuffix(titles[0], "(active)") {
		t.Fatalf("profile list: %q", titles)
	}
	// The cursor is on the YARA-X heading: the list is that section's,
	// and the pick leaves CAPA's and FEATURES' profiles alone.
	if !strings.HasPrefix(titles[0], "Filter for YARA-X: ") {
		t.Errorf("the list does not say whose profile it is: %q", titles[0])
	}
	press(a, "r", "a", "r", "e", "-", "m", "enter")
	yara, capa, feat := a.evLens(evidence.KindYaraRule), a.evLens(evidence.KindCapaRule), a.evLens(evidence.KindFeature)
	if yara.Profile().ID != "rare-mal" || capa.Profile().ID != "default" || feat.Profile().ID != "default" {
		t.Fatalf("profiles: yara %s capa %s features %s", yara.Profile().ID, capa.Profile().ID, feat.Profile().ID)
	}
	if !strings.Contains(a.Status(), "YARA-X: rare") || !strings.Contains(evText(a), "YARA-X  [rare]") {
		t.Errorf("after switch: %q\n%s", a.Status(), evText(a))
	}
	// A click on the FEATURES heading's chip steps that section's
	// profile, in place: no palette, and the other two stay.
	x, y := profChipXY(t, a, evidence.KindFeature)
	click(a, x, y)
	if a.PaletteOpen() || feat.Profile().ID != "no-goodware" || capa.Profile().ID != "default" || yara.Profile().ID != "rare-mal" {
		t.Fatalf("chip click: palette %v, yara %s capa %s features %s", a.PaletteOpen(), yara.Profile().ID, capa.Profile().ID, feat.Profile().ID)
	}
	if !strings.Contains(a.Status(), "FEATURES: no goodware") || !strings.Contains(a.Status(), "hidden (H shows)") {
		t.Errorf("chip click status: %q", a.Status())
	}
	// rare-mal: good == 0 hides features seen in goodware. Strings have
	// no corpus prevalence and are not the profile's to hide.
	if !strings.Contains(evText(a), "hidden") || !strings.Contains(evText(a), `"krnl32.dll"`) {
		t.Errorf("rare-mal panel:\n%s", evText(a))
	}
	n, _ := a.evPanel.Hidden()
	if n == 0 {
		t.Error("nothing hidden")
	}
	// ] P / [ P step the profile of the section under the cursor (the
	// click put it on the FEATURES heading); the status names it.
	press(a, "]", "P")
	if feat.Profile().ID != "rare-mal" || yara.Profile().ID != "rare-mal" || !strings.Contains(a.Status(), "FEATURES: rare") {
		t.Errorf("] P: features %s yara %s %q", feat.Profile().ID, yara.Profile().ID, a.Status())
	}
	press(a, "[", "P", "[", "P")
	if feat.Profile().ID != DefaultProfileID() {
		t.Errorf("[ P: %s", feat.Profile().ID)
	}
	// A :filter is its section's alone, and a step puts the section at
	// the new profile's own.
	a.Run("profile.filter", Args{Name: "good == 0"})
	if !feat.Modified() || yara.Modified() {
		t.Errorf(":filter in FEATURES: features %v yara %v", feat.Modified(), yara.Modified())
	}
	press(a, "]", "P")
	if feat.Modified() || feat.Profile().ID != "no-goodware" {
		t.Errorf(":filter after a step: modified %v, profile %s", feat.Modified(), feat.Title())
	}
	// The palette steps a section by name, wherever the cursor is.
	byName := 0
	for _, e := range a.profileEntries() {
		if e.Command == "profile.use" && e.Args.Lens != "" && e.Args.Name == "" {
			byName++
		}
	}
	if byName != len(evlist.ProfiledKinds())+1 { // and STRINGS's
		t.Errorf("%d palette entries step a section's filter", byName)
	}
	a.Run("profile.use", Args{Step: 1, Lens: evlist.LensNameOf(evidence.KindCapaRule)})
	if capa.Profile().ID != "no-goodware" {
		t.Errorf("palette step: capa %s", capa.Profile().ID)
	}
	// Stepping a section goes round its own profiles, never to the
	// strings-only one, and naming that one is refused.
	for range len(profile.Builtins()) + 1 {
		a.Run("profile.use", Args{Step: 1, Lens: featuresLens})
		if feat.Profile().ID == "only-strings" {
			t.Fatal("FEATURES stepped to only-strings")
		}
	}
	was := feat.Profile().ID
	a.Run("profile.use", Args{Name: "only-strings", Lens: featuresLens})
	if feat.Profile().ID != was || !strings.Contains(a.Status(), "only-strings lists no feature") {
		t.Errorf("only-strings on FEATURES: %s %q", feat.Profile().ID, a.Status())
	}
	// In STRINGS there is no profile, but ] P steps its chip as it steps
	// a profile's.
	press(a, "ctrl+w", "h", "G")
	press(a, "]", "P")
	if !strings.Contains(a.Status(), "STRINGS: uncommon") || a.strFilt.Hide != views.Uncommon {
		t.Errorf("] P in STRINGS: %q", a.Status())
	}
	press(a, "[", "P")
	// The title is not a picker any more: a click there only focuses.
	er, _ := a.Layout().Rect(PanelEvidence)
	click(a, er.X+3+len("Evidence")+2, er.Y)
	if a.PaletteOpen() || a.Focus() != PanelEvidence {
		t.Errorf("title click: open %v focus %s", a.PaletteOpen(), a.Focus())
	}
	// A click on the word "Evidence" only focuses.
	press(a, "ctrl+w", "l")
	click(a, er.X+4, er.Y)
	if a.PaletteOpen() || a.Focus() != PanelEvidence {
		t.Errorf("name click: open %v focus %s", a.PaletteOpen(), a.Focus())
	}
}

// DefaultProfileID is profile.DefaultID (keeps the test readable).
func DefaultProfileID() string { return profile.DefaultID }

// profChipXY is the screen cell of the profile chip on kind k's heading.
func profChipXY(t *testing.T, a *App, k evidence.Kind) (int, int) {
	t.Helper()
	a.Render()
	er, _ := a.Layout().Rect(PanelEvidence)
	for y := range er.H - 2 {
		for x := range er.W - 2 {
			if name, ok := a.evPanel.ProfileAt(views.Point{X: x, Y: y}); ok && name == evlist.LensNameOf(k) {
				return er.X + 1 + x, er.Y + 1 + y
			}
		}
	}
	t.Fatalf("no profile chip on %s's heading:\n%s", evlist.SectionTitle(k), evText(a))
	return 0, 0
}

// A section's one filter is the profile chip on its heading:
// no checkboxes, no [clear], no chip keys.
// Stepping it walks that section's profiles, and no other section moves.
func TestSectionOneSelector(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 160, 48, nil), nil)
	for _, old := range []string{"[ ]", "[x]", "0 good", evlist.ClearLabel} {
		if strings.Contains(evText(a), old) {
			t.Errorf("%q is still drawn:\n%s", old, evText(a))
		}
	}
	if _, ok := a.reg.Get("chip.toggle"); ok {
		t.Error("chip.toggle is still a command")
	}
	for _, e := range a.reg.Palette() {
		if e.Command == "chip.toggle" {
			t.Errorf("palette entry %q", e.Title)
		}
	}
	l, yara, capa := a.evLens(evidence.KindFeature), a.evLens(evidence.KindYaraRule), a.evLens(evidence.KindCapaRule)
	// Clicks on FEATURES' chip walk its profiles in order, skipping the
	// strings-only one, and leave YARA-X and CAPA where they are.
	want := []string{"no goodware", "rare", "in cart", "all"}
	for _, label := range want {
		x, y := profChipXY(t, a, evidence.KindFeature)
		click(a, x, y)
		if l.LabelFor(evidence.KindFeature) != label || yara.Modified() || yara.Profile().ID != profile.DefaultID || capa.Profile().ID != profile.DefaultID {
			t.Errorf("step to %q: FEATURES is %q, YARA-X %q, CAPA %q", label, l.LabelFor(evidence.KindFeature), yara.Label(), capa.Label())
		}
		if !strings.Contains(evText(a), "FEATURES  ["+label+"]") || !strings.Contains(a.Status(), "FEATURES: "+label) {
			t.Errorf("FEATURES at %q: status %q\n%s", label, a.Status(), evText(a))
		}
	}
	// YARA-X is not offered "in cart": the cart takes no rule's match,
	// so it would only empty the section.
	for _, p := range a.profilesFor(evlist.LensNameOf(evidence.KindYaraRule)) {
		if p.ID == "carted" {
			t.Error("in cart is offered on YARA-X")
		}
	}
	if !slices.ContainsFunc(a.profilesFor(evlist.LensNameOf(evidence.KindFeature)), func(p *profile.Profile) bool { return p.ID == "carted" }) {
		t.Error("in cart is not offered on FEATURES")
	}
}

// builtinProfile is the App's profile id.
// What a section's profile hides is shown for that section alone.
func TestRevealHidden(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 160, 48, nil), nil)
	// Nothing hidden in YARA-X: H says so.
	press(a, "ctrl+w", "h", "g", "g", "H")
	if _, on := a.evPanel.Hidden(); on || !strings.Contains(a.Status(), "YARA-X: its profile hides nothing") {
		t.Errorf("H in YARA-X: %q", a.Status())
	}
	press(a, "H")
	x, y := profChipXY(t, a, evidence.KindFeature)
	click(a, x, y) // FEATURES: no goodware, and the cursor in it
	hidden, _ := a.evPanel.Hidden()
	rows := a.evPanel.Rows()
	if hidden == 0 {
		t.Fatalf("no goodware hides no feature:\n%s", evText(a))
	}
	press(a, "H")
	if n, on := a.evPanel.Hidden(); !on || n != hidden || !strings.Contains(a.Status(), "FEATURES: ") || !strings.Contains(a.Status(), "shown dimmed") {
		t.Errorf("H: %d %v rows %d→%d %q", n, on, rows, a.evPanel.Rows(), a.Status())
	}
	if !strings.Contains(evText(a), "dimmed") {
		t.Errorf("no dimmed tail:\n%s", evText(a))
	}
	press(a, "H")
	if _, on := a.evPanel.Hidden(); on || a.evPanel.Rows() != rows {
		t.Error("H again did not hide")
	}
	// A click on "N hidden" reveals. Find a tail row with only hidden.
	press(a, "ctrl+w", "h", "g", "g")
	er, _ := a.Layout().Rect(PanelEvidence)
	found := false
	for i, l := range evRows(a) {
		if j := strings.Index(l, " hidden"); j > 0 {
			k := strings.LastIndex(l[:j], " ")
			click(a, er.X+1+len([]rune(l[:k]))+1, er.Y+1+i)
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no hidden row:\n%s", evText(a))
	}
	if _, on := a.evPanel.Hidden(); !on {
		t.Error("click on N hidden did not reveal")
	}
	// A goto to hidden evidence reveals it.
	press(a, "H")
	var hiddenKey string
	for _, e := range a.Evidence().All() {
		if e.Kind != evidence.KindString && !a.evLens(e.Kind).Keep(e, a.profileEnv()) {
			hiddenKey = e.Key
			break
		}
	}
	a.Run("jump.to", Args{Key: hiddenKey})
	a.Render()
	if k, _ := a.evPanel.CursorKey(); k != hiddenKey {
		t.Errorf("goto hidden: cursor %q want %q", k, hiddenKey)
	}
	if _, on := a.evPanel.Hidden(); !on {
		t.Error("goto hidden did not reveal")
	}
	// The folded-section menu offers it.
	a.Run("menu.open", Args{Panel: PanelEvidence, Cursor: true})
	if _, items := a.MenuOpen(); !slices.Contains(items, "Hide via profile") {
		t.Errorf("evidence menu: %v", items)
	}
}

func TestProfileFilterAndHide(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 98, 22, nil), nil)
	press(a, ":")
	for _, r := range "filter mal == 5 and" {
		press(a, keyName(r))
	}
	if it := a.palette.items; len(it) != 1 || it[0].runnable || !strings.Contains(it[0].Title, "col 13: expected a condition") {
		t.Fatalf("parse error item: %+v", it)
	}
	for _, r := range " good == 0" {
		press(a, keyName(r))
	}
	if it := a.palette.items; len(it) != 1 || !it[0].runnable || !strings.Contains(it[0].Title, "match") {
		t.Fatalf("filter item: %+v", it)
	}
	press(a, "enter")
	l := a.evLens(evidence.KindYaraRule) // the cursor's section
	if a.evLens(evidence.KindFeature).Modified() {
		t.Error(":filter reached FEATURES from the YARA-X section")
	}
	if l.FilterText() != "mal == 5 and good == 0" || !l.Modified() || !strings.Contains(a.Status(), "filter mal == 5") {
		t.Errorf("filter %q status %q", l.FilterText(), a.Status())
	}
	if got := ruleOrder(a); got != "SB_Loader" {
		t.Errorf("filtered rules: %q", got)
	}
	// g f opens the palette on the current filter.
	press(a, "g", "f")
	if !a.PaletteOpen() || a.palette.query != ":filter mal == 5 and good == 0" {
		t.Errorf("g f: %q", a.palette.query)
	}
	press(a, "ctrl+u")
	for _, r := range ":filter" {
		press(a, keyName(r))
	}
	press(a, "enter") // the reset item
	if l.Modified() {
		t.Errorf("reset: %q", l.FilterText())
	}
	// g h hides the row under the cursor via the profile.
	press(a, "ctrl+w", "h", "g", "g", "j")
	key, _ := a.evPanel.CursorKey()
	press(a, "g", "h")
	if strings.Contains(ruleOrder(a), strings.TrimPrefix(key, "yara:prod/")) || !strings.Contains(l.FilterText(), `key != "`+key+`"`) {
		t.Errorf("hide %s: %q %q", key, ruleOrder(a), l.FilterText())
	}
}

// keyName is the press() name of a typed character.
func keyName(r rune) string {
	if r == ' ' {
		return "space"
	}
	return string(r)
}

func TestProfileSave(t *testing.T) {
	dir := t.TempDir()
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 98, 22, nil), &Profiles{Dir: dir})
	a.Run("profile.filter", Args{Name: "good == 0"})
	press(a, "g", "s")
	if !a.PaletteOpen() || a.palette.query != ":profile save " {
		t.Fatalf("g s: %q", a.palette.query)
	}
	for _, r := range "my view" {
		press(a, keyName(r))
	}
	if it := a.palette.items; len(it) != 1 || it[0].runnable {
		t.Fatalf("bad name accepted: %+v", it)
	}
	press(a, "backspace", "backspace", "backspace", "backspace", "backspace")
	for _, r := range "-zero" {
		press(a, keyName(r))
	}
	if it := a.palette.items; len(it) != 1 || !it[0].runnable || !strings.Contains(it[0].Title, "Save profiles/my-zero.toml from default*") {
		t.Fatalf("save item: %+v", it)
	}
	_, cmd := a.Update(keyMsg("enter")) // the save runs as a command: file I/O off the UI goroutine
	if cmd == nil {
		t.Fatal("save returned no command")
	}
	a.Update(cmd())
	a.Render()
	l := a.evLens(evidence.KindYaraRule)
	if l.Profile().ID != "my-zero" || l.Modified() || !strings.Contains(a.Status(), "saved profile my-zero") {
		t.Errorf("after save: %s %v %q", l.Profile().ID, l.Modified(), a.Status())
	}
	data, err := os.ReadFile(filepath.Join(dir, "my-zero.toml"))
	if err != nil || !strings.Contains(string(data), `filter = "good == 0"`) {
		t.Fatalf("%v\n%s", err, data)
	}
	if p, ok := profile.LoadDir(dir).Get("my-zero"); !ok || p.Filter != "good == 0" {
		t.Errorf("reload: %+v", p)
	}
	// The profile list now has it, and ":profile my" finds it.
	press(a, ":")
	for _, r := range "profile my" {
		press(a, keyName(r))
	}
	if it := a.palette.items; len(it) == 0 || !strings.Contains(it[0].Title, "my-zero") || !strings.HasSuffix(it[0].Title, "(active)") {
		t.Errorf(":profile my: %+v", it)
	}
	press(a, "esc")
	// Without a home there is nowhere to save.
	b := withProfiles(newEvidenceApp(t, fixtureSample(), 98, 22, nil), nil)
	b.Run("profile.save", Args{Name: "x"})
	if !strings.Contains(b.Status(), "cannot be saved") {
		t.Errorf("no home: %q", b.Status())
	}
}

func TestPaletteEvidencePrefix(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 98, 22, nil), nil)
	press(a, "@")
	if !a.PaletteOpen() || len(a.palette.items) != a.Evidence().Len() {
		t.Fatalf("@: %d items, %d keys", len(a.palette.items), a.Evidence().Len())
	}
	for _, r := range "imphash" {
		press(a, keyName(r))
	}
	if len(a.palette.items) == 0 || !strings.HasPrefix(a.palette.items[0].Title, "@pe.imphash=") {
		t.Fatalf("@imphash: %+v", a.palette.items)
	}
	press(a, "enter")
	if !strings.HasPrefix(selKey(a), "feature:pe.imphash=") {
		t.Errorf("selected %q", selKey(a))
	}
	// Hidden evidence is marked.
	a.Run("profile.filter", Args{Name: "good == 0"})
	press(a, "@")
	hidden := 0
	for _, it := range a.palette.items {
		if strings.HasSuffix(it.Title, "(hidden)") {
			hidden++
		}
	}
	if n, _ := a.evPanel.Hidden(); hidden == 0 || hidden < n {
		t.Errorf("%d hidden entries marked, panel hides %d", hidden, n)
	}
}

func TestProfileConfigProblems(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 98, 22, nil), &Profiles{
		Config:   config.File{Views: map[string]config.ViewConfig{"evidence": {Profile: "nope", Sort: []string{"bad"}}}},
		Problems: []string{"profiles/x.toml: col 3: boom\n  good ==\n  ^"},
	})
	if a.lens("evidence").Profile().ID != "default" || a.Status() != "profiles: profiles/x.toml: col 3: boom (+2 more)" {
		t.Errorf("%s %q", a.lens("evidence").Profile().ID, a.Status())
	}
	// LoadProfiles reads profiles/ and config.toml.
	home := t.TempDir()
	paths := config.PathsFor(home)
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(paths.Profiles, "mine.toml"), []byte(`filter = "carted"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Config, []byte("[views.evidence]\nprofile = \"mine\"\n[layouts]\nx = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := LoadProfiles(paths)
	if _, ok := p.Set.Get("mine"); !ok || p.Config.View("evidence").Profile != "mine" || len(p.Problems) != 1 || p.Dir != paths.Profiles {
		t.Errorf("%+v", p)
	}
	b := withProfiles(newEvidenceApp(t, fixtureSample(), 98, 22, nil), p)
	// A "carted" profile is not for YARA-X (the cart takes no rule's
	// match), so that section lists its rules as the default does.
	if b.lens("evidence").Profile().ID != "mine" || ruleOrder(b) != "SB_Condition,SB_Loader,SB_Stale" {
		t.Errorf("mine: %s %q", b.lens("evidence").Profile().ID, ruleOrder(b))
	}
}

func TestStructureRareMark(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 98, 22, nil), nil)
	press(a, "3")
	if !strings.Contains(ansiPlain(a), structure.RareMark+" ") {
		t.Fatalf("no ! with the default thresholds:\n%s", ansiPlain(a))
	}
	strict := &profile.Profile{ID: "strict", Filter: "", Capa: true, Features: true, Thresholds: profile.Thresholds{RareGoodPct: 0, RareMalPct: 0}}
	withProfiles(a, &Profiles{Set: profile.NewSet(strict), Config: config.File{Views: map[string]config.ViewConfig{"evidence": {Profile: "strict"}}}})
	r, _ := a.Layout().Rect(PanelCenter)
	for _, l := range plain(a)[r.Y : r.Y+r.H] {
		cells := []rune(l)
		if len(cells) > r.X+r.W && strings.Contains(string(cells[r.X:r.X+r.W]), "! ") {
			t.Errorf("! with rare_good_pct 0: %q", l)
		}
	}
}

func TestProfileParity(t *testing.T) {
	a := withProfiles(newEvidenceApp(t, fixtureSample(), 98, 22, nil), nil)
	for _, id := range []CommandID{"profile.pick", "profile.use", "evidence.reveal", "profile.save", "profile.filter", "profile.hide"} {
		if _, ok := a.reg.Get(id); !ok {
			t.Errorf("%s not registered", id)
		}
	}
	// The panel menu on the Evidence panel has the profile items.
	a.Run("menu.open", Args{Panel: PanelEvidence, Cursor: true})
	_, items := a.MenuOpen()
	for _, want := range []string{"Next filter", "Previous filter", "Edit the filter…", "Save as a new profile…"} {
		if !slices.Contains(items, want) {
			t.Errorf("menu lacks %q: %v", want, items)
		}
	}
	press(a, "esc")
	if !slices.Contains(items, "List this section's filters in the palette…") {
		t.Errorf("the menu has no way to the palette's list: %v", items)
	}
	// The Evidence panel draws its profiles' chips, and is a Revealer.
	var v views.View = a.evPanel
	if _, ok := v.(views.ProfileChips); !ok {
		t.Error("not a ProfileChips")
	}
	if _, ok := v.(views.Revealer); !ok {
		t.Error("not a Revealer")
	}
	_ = evlist.Options{}
	_ = tea.KeyPressMsg{}
}

func TestGoldenProfiles(t *testing.T) {
	// The chip row with 0 good and features toggled: hidden counts per
	// section and "default*" in the title.
	goldenEvidence(t, "chips", func(a *App) {
		withProfiles(a, nil)
		press(a, "\\", "0", "\\", "f")
	})
	// A profile switch through the % list.
	goldenEvidence(t, "profile_switch", func(a *App) {
		withProfiles(a, nil)
		press(a, "%", "r", "a", "r", "e", "-", "m", "enter")
	})
	// N hidden, revealed: the hidden rows dimmed after the shown ones.
	goldenEvidence(t, "hidden", func(a *App) {
		withProfiles(a, nil)
		press(a, "\\", "0", "H", "ctrl+w", "h")
	})
}
