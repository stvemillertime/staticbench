package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/buffer"
	"staticbench/internal/config"
	"staticbench/internal/deadline"
	"staticbench/internal/derive"
	"staticbench/internal/derive/transform"
	"staticbench/internal/evidence"
	"staticbench/internal/format"
	"staticbench/internal/plugin"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
)

// Recipes in the shell.
//
// g X (or "Transform…" in the bytes and Structure menus, or the palette)
// opens the recipe editor on the span under the target view's cursor: the
// span is the recipe's leading slice, and the analyst types the steps
// after it ("base64 | rc4(key=@0x8f00+16) | zlib"). Every edit runs the
// recipe in a job and the editor shows each step's output size, entropy
// and printable share, the format of the result and its first bytes.
// Enter opens the result as a derived buffer (derived.go); Ctrl-S saves
// the steps as recipes/<name>.toml with whether a buffer it makes is
// scanned at once.
//
// A saved recipe applies to the span under the cursor from the menu, from the
// palette ("Recipe: <name>", or ":recipe <name>") and from g R, which
// lists them; g . applies the last recipe used again. A saved recipe that
// starts with its own slice reads that span whatever is selected.
//
// Nothing here runs on the UI goroutine but parsing the line being typed:
// a recipe reads the sample, so it runs in a tea.Cmd, and the transforms
// only compute (nothing is executed or emulated, and no bytes are
// written anywhere).

// Recipes configure saved recipes for New.
type Recipes struct {
	Set *derive.Set // nil: none
	// Dir is recipes/ under the staticbench home, where Ctrl-S writes; ""
	// cannot save.
	Dir string
}

// LoadRecipes reads recipes/*.toml under paths (before the UI starts: a
// few small files).
func LoadRecipes(paths config.Paths) *Recipes {
	return &Recipes{Set: derive.LoadDir(paths.Recipes), Dir: paths.Recipes}
}

// lastRecipe is what g . applies again.
type lastRecipe struct {
	tail   string // the steps after the slice ("" = none yet)
	name   string // the saved recipe it came from, "" for a typed one
	noScan bool
}

type recipeState struct {
	set  *derive.Set
	dir  string
	last lastRecipe
}

// recipesLoadedMsg is recipes/ read again, after a transform plugin was
// switched: a saved recipe with the plugin's step reads only while the
// plugin is on.
type recipesLoadedMsg struct{ set *derive.Set }

// reloadRecipes reads recipes/ again in a job when e is a transform.
func (a *App) reloadRecipes(e plugin.Entry) tea.Cmd {
	dir := a.recipes.dir
	if dir == "" || e.Manifest == nil || e.Manifest.Kind != plugin.Transform || a.set.opts.SetTransforms == nil {
		return nil
	}
	return func() tea.Msg { return recipesLoadedMsg{set: derive.LoadDir(dir)} }
}

func (a *App) initRecipes(opts *Recipes) {
	if opts == nil {
		opts = &Recipes{}
	}
	a.recipes = recipeState{set: opts.Set, dir: opts.Dir}
	if a.recipes.set == nil {
		a.recipes.set = derive.NewSet()
	}
	if ps := a.recipes.set.Problems; len(ps) > 0 && a.status == "" {
		a.status = "recipes: " + ps[0]
		if len(ps) > 1 {
			a.status += fmt.Sprintf(" (+%d more)", len(ps)-1)
		}
	}
}

// --- commands ---

// canSpan: the target has at least two bytes for a recipe to read.
func canSpan(a *App, args Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case a.provisional:
		return false, "the sample is still being hashed"
	}
	_, n, ok := a.targetSpan(args)
	switch {
	case !ok:
		return false, "nothing with bytes under the cursor"
	case n < 2:
		return false, "select bytes first (v), or put the cursor on a section or a match"
	}
	return true, ""
}

func canRecipeEdit(a *App, args Args) (bool, string) {
	if args.Name != "" {
		if s, ok := a.recipes.set.Get(args.Name); ok && s.Fixed() {
			return canSample(a, args) // it names its own span
		}
	}
	return canSpan(a, args)
}

func canRecipeApply(a *App, args Args) (bool, string) {
	if ok, why := canSample(a, args); !ok {
		return false, why
	}
	if a.recipes.set.Len() == 0 {
		return false, "no saved recipes yet (g X opens the editor; Ctrl-S saves one)"
	}
	if args.Name == "" {
		return true, "" // the list
	}
	s, ok := a.recipes.set.Get(args.Name)
	if !ok {
		return false, fmt.Sprintf("no saved recipe %q", args.Name)
	}
	if s.Fixed() {
		return true, ""
	}
	return canSpan(a, args)
}

func canRecipeAgain(a *App, args Args) (bool, string) {
	if a.recipes.last.tail == "" {
		return false, "no recipe used yet in this session (g X opens the editor, g R lists the saved ones)"
	}
	return canSpan(a, args)
}

func canDeriveScan(a *App, _ Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case !a.isDerived():
		return false, "this sample is not a derived buffer (a file is scanned when it opens)"
	case !a.der.unscanned:
		return false, "this buffer is scanned already"
	}
	return true, ""
}

func unscannedTab(a *App, _ layout.ID) bool { return a.isDerived() && a.der.unscanned }

func hasLastRecipe(a *App, _ layout.ID) bool { return a.recipes.last.tail != "" }

// cmdRecipeEdit is recipe.edit: the editor on the target span, empty or
// (Args.Name) loaded with a saved recipe.
func (a *App) cmdRecipeEdit(args Args) tea.Cmd {
	if ok, why := canRecipeEdit(a, args); !ok {
		a.status = why
		return nil
	}
	off, n, _ := a.targetSpan(args)
	ed := &recipeEditor{parent: a.buf.ID, off: off, n: n, scan: true, text: args.Text}
	if args.Name != "" {
		s, ok := a.recipes.set.Get(args.Name)
		if !ok {
			a.status = fmt.Sprintf("no saved recipe %q", args.Name)
			return nil
		}
		ed.text, ed.name, ed.scan = s.Recipe, s.ID, s.AutoScan
		if r, err := derive.Parse(s.Recipe); err == nil && s.Fixed() {
			lo, ln, err := r.Lead(a.buf.Size)
			if err != nil {
				a.status = fmt.Sprintf("recipe %s: %v", s.ID, err)
				return nil
			}
			ed.off, ed.n, ed.text, ed.fixed = lo, ln, r.Tail(), true
		}
	}
	ed.cur = len(ed.text)
	a.keys.Reset()
	a.menu, a.palette = nil, nil
	a.recipeEd = ed
	return a.recipeChanged()
}

// cmdRecipeApply is recipe.apply: a saved recipe on the target span, or
// (no name) the list of them.
func (a *App) cmdRecipeApply(args Args) tea.Cmd {
	if ok, why := canRecipeApply(a, args); !ok {
		a.status = why
		return nil
	}
	if args.Name == "" {
		a.openPalette(":recipe ")
		return nil
	}
	s, _ := a.recipes.set.Get(args.Name)
	off, n, _ := a.targetSpan(args)
	recipe := s.For(off, n)
	a.recipes.last = lastRecipe{tail: s.Recipe, name: s.ID, noScan: !s.AutoScan}
	if s.Fixed() {
		a.recipes.last.tail = "" // it reads its own span: there is nothing to apply to another
	}
	return a.deriveRecipe(a.sampleTab, recipe, "", !s.AutoScan)
}

// cmdRecipeAgain is recipe.again: the last recipe on the target span.
func (a *App) cmdRecipeAgain(args Args) tea.Cmd {
	if ok, why := canRecipeAgain(a, args); !ok {
		a.status = why
		return nil
	}
	off, n, _ := a.targetSpan(args)
	l := a.recipes.last
	return a.deriveRecipe(a.sampleTab, derive.Join(off, n, l.tail), "", l.noScan)
}

// cmdBase64 is transform.base64: the target span decoded from base64
// into a derived buffer, in one step. Whitespace and
// quotes around the text are left out of the span first, so a quoted
// string row decodes as it is; the decoder skips whitespace inside. A
// span that is not base64 ends in the status line, not a tab.
func (a *App) cmdBase64(args Args) tea.Cmd {
	if ok, why := canSpan(a, args); !ok {
		a.status = why
		return nil
	}
	off, n, _ := a.targetSpan(args)
	off, n = trimQuoted(a.buf.Data, off, n)
	if n < 2 {
		a.status = "decode base64: no base64 text here, only quotes and spaces"
		return nil
	}
	return a.deriveRecipe(a.sampleTab, derive.Join(off, n, "base64"), "", false)
}

// trimQuoted narrows [off, off+n) past the whitespace and quotes at
// either end, as far as data holds it.
func trimQuoted(data []byte, off, n int64) (int64, int64) {
	if off < 0 || off >= int64(len(data)) {
		return off, n
	}
	n = min(n, int64(len(data))-off)
	trim := func(b byte) bool {
		switch b {
		case ' ', '\t', '\r', '\n', '"', '\'', '`':
			return true
		}
		return false
	}
	for n > 0 && trim(data[off]) {
		off, n = off+1, n-1
	}
	for n > 0 && trim(data[off+n-1]) {
		n--
	}
	return off, n
}

// cmdDeriveScan is derive.scan: the engines over a derived buffer that
// was not scanned when it was made.
func (a *App) cmdDeriveScan(args Args) tea.Cmd {
	if ok, why := canDeriveScan(a, args); !ok {
		a.status = why
		return nil
	}
	t := a.sampleTab
	t.der.unscanned = false
	a.loadDerived(t)
	a.analyze(t)
	a.status = "scanning " + shortID(t) + "…"
	return nil
}

func recipeCommands() []Command {
	return []Command{
		{
			ID: "recipe.edit", Title: "Transform… (recipe editor)",
			Bindings: []Binding{{Keys: []string{"g X"}, Short: "Transform… (recipe editor)", Title: "Recipe editor: transform the selection, section or match…"}},
			Run:      (*App).cmdRecipeEdit,
		},
		{
			ID: "recipe.apply", Title: "Apply a saved recipe…",
			Bindings: []Binding{{Keys: []string{"g R"}, Short: "Apply a saved recipe…", Title: "Recipe: apply a saved recipe… (:recipe lists them)"}},
			Run:      (*App).cmdRecipeApply,
		},
		{
			ID: "recipe.again", Title: "Apply the last recipe again",
			Bindings: []Binding{{Keys: []string{"g ."}, Short: "Apply the last recipe again", Title: "Recipe: apply the last recipe to this selection"}},
			Run:      (*App).cmdRecipeAgain,
		},
		{
			ID: "transform.base64", Title: "Decode base64",
			Bindings: []Binding{{Keys: []string{"g ^"}, Short: "Decode base64", Title: "Decode base64: the selection, string or match as a derived buffer"}},
			Run:      (*App).cmdBase64,
		},
		{
			ID: "derive.scan", Title: "Scan this derived buffer",
			Bindings: []Binding{{Keys: []string{"g S"}, Short: "Scan this derived buffer", Title: "Derive: scan a derived buffer that was not scanned when it was made"}},
			Run:      (*App).cmdDeriveScan,
		},
	}
}

// recipeMenuMax caps the saved recipes a menu lists by name; the rest are
// behind "Apply a saved recipe…".
const recipeMenuMax = 4

// recipeMenu is the bytes and Structure menus' saved recipes.
func (a *App) recipeMenu() []menuSpec {
	if a.sampleTab == nil || a.buf == nil {
		return nil
	}
	out := make([]menuSpec, 0, recipeMenuMax)
	for i, s := range a.recipes.set.List() {
		if i == recipeMenuMax {
			break
		}
		title := "Apply recipe " + s.ID
		out = append(out, menuSpec{Title: title, Command: "recipe.apply", Args: Args{Name: s.ID}})
	}
	return out
}

// --- palette ---

// recipeEntries are the palette's saved recipes: one "Recipe: …" entry
// each.
func (a *App) recipeEntries() []PaletteEntry {
	list := a.recipes.set.List()
	out := make([]PaletteEntry, 0, len(list))
	for _, s := range list {
		title := "Recipe: " + s.ID
		title += " · " + s.Recipe
		if s.Description != "" {
			title += " · " + s.Description
		}
		out = append(out, PaletteEntry{Command: "recipe.apply", Title: title, Args: Args{Name: s.ID}})
	}
	return out
}

// recipeGoto resolves ":recipe …": the saved recipes that match, or
// ":recipe edit <name>" to load one into the editor.
func (a *App) recipeGoto(rest string) []paletteItem {
	if sub, arg, _ := strings.Cut(rest, " "); strings.EqualFold(sub, "edit") {
		arg = strings.TrimSpace(arg)
		if s, ok := a.recipes.set.Get(arg); ok {
			return []paletteItem{{PaletteEntry: PaletteEntry{Command: "recipe.edit", Title: "Edit recipe " + s.ID + " · " + s.Recipe, Args: Args{Name: s.ID}}, runnable: true}}
		}
		var out []paletteItem
		for i, s := range a.recipes.set.List() {
			if sc, ok := fuzzy(arg, s.ID); ok {
				out = append(out, paletteItem{PaletteEntry: PaletteEntry{Command: "recipe.edit", Title: "Edit recipe " + s.ID + " · " + s.Recipe, Args: Args{Name: s.ID}}, runnable: true, score: sc, order: i})
			}
		}
		if len(out) == 0 {
			out = append(out, hintItem(fmt.Sprintf("recipe edit: none matches %q", arg)))
		}
		return out
	}
	var out []paletteItem
	for i, e := range a.recipeEntries() {
		if s, ok := fuzzy(rest, strings.TrimPrefix(e.Title, "Recipe: ")); ok {
			out = append(out, paletteItem{PaletteEntry: e, runnable: true, score: s, order: i})
		}
	}
	switch {
	case a.recipes.set.Len() == 0:
		out = append(out, hintItem("recipe: none saved yet (g X opens the editor; Ctrl-S saves one to recipes/)"))
	case len(out) == 0:
		out = append(out, hintItem(fmt.Sprintf("recipe: none matches %q (:recipe edit <name> loads one into the editor)", rest)))
	}
	return out
}

// --- the editor ---

// Editor fields.
const (
	recRecipe = iota
	recName
	recScan
	recFields
)

const (
	maxRecipeText = 2048 // the typed steps; derive.Parse bounds the whole recipe
	maxRecipeName = 64
	// recipeHead is how much of the result the preview keeps for its hex
	// rows, and recipeScoreMax how much of each step's output is scored.
	recipeHead     = 96
	recipeScoreMax = 1 << 20
)

type recipeEditor struct {
	parent evidence.BufferID
	off, n int64 // the source span: the leading slice
	fixed  bool  // the span came from the saved recipe, not the cursor

	field int
	text  string // the steps after the slice
	cur   int    // byte offset of the cursor in text
	name  string
	scan  bool

	// The line as typed parses, or perr says where it does not.
	perr *derive.SyntaxError
	// gen counts edits; a preview is for one gen.
	gen     uint64
	running bool
	stale   bool // an edit landed while a preview was running
	prev    *recipePreview

	rect layout.Rect
	hits []editorHit
	// textX is the screen column of the text's first cell and textOff the
	// byte it shows there, for clicks.
	textX, textY, textOff int
}

// recipeStep is one step's row in the preview.
type recipeStep struct {
	label     string
	size      int
	entropy   float64
	printable float64
}

// recipePreview is one run of the editor's recipe.
type recipePreview struct {
	gen    uint64
	steps  []recipeStep
	err    string // the failing step's error ("" = it ran)
	failed int    // the failing step, counted from 0
	head   []byte // the result's first bytes (a copy)
	size   int
	format evidence.FormatInfo
}

type recipePreviewMsg struct {
	parent evidence.BufferID
	prev   *recipePreview
}

type recipeSavedMsg struct {
	s    *derive.Saved
	path string
	err  error
	over bool
}

// RecipeEditorOpen reports whether the recipe editor is showing, and the
// recipe it would run.
func (a *App) RecipeEditorOpen() (string, bool) {
	if a.recipeEd == nil {
		return "", false
	}
	return a.recipeEd.recipe(), true
}

// recipe is the whole recipe: the span's slice and the typed steps.
func (e *recipeEditor) recipe() string { return derive.Join(e.off, e.n, e.text) }

// lead is the fixed prefix shown before the typed steps.
func (e *recipeEditor) lead() string { return derive.SliceRecipe(e.off, e.n) + " | " }

// recipeChanged runs after every edit: it parses the line (cheap, on the
// UI goroutine) and starts a preview job, or notes that one is due when
// one is still running.
func (a *App) recipeChanged() tea.Cmd {
	e := a.recipeEd
	e.gen++
	e.perr = nil
	r, err := derive.Parse(e.recipe())
	if err != nil {
		se, _ := derive.IsSyntax(err)
		e.perr = se
		return nil
	}
	if e.running {
		e.stale = true
		return nil
	}
	t := a.tabWith(e.parent)
	if t == nil {
		return nil
	}
	e.running, e.stale = true, false
	gen, parent := e.gen, t.buf
	return tabCmd(ctxOf(t), "recipe preview", func(ctx context.Context) tea.Msg {
		return recipePreviewMsg{parent: parent.ID, prev: runPreview(ctx, gen, parent.Data, r)}
	}, func(err error) tea.Msg {
		return recipePreviewMsg{parent: parent.ID, prev: &recipePreview{gen: gen, failed: 0, err: err.Error()}}
	})
}

// runPreview runs r over parent and scores each step. It reads the
// sample, so it runs in a tea.Cmd under buffer.Guard.
func runPreview(ctx context.Context, gen uint64, parent []byte, r *derive.Recipe) *recipePreview {
	p := &recipePreview{gen: gen, failed: -1}
	if err := buffer.Guard(func() {
		// Walk, not Trace: each step is scored while it is live, and at
		// most two outputs are held.
		r.Walk(ctx, parent, func(i int, out []byte, err error) bool {
			st := recipeStep{label: r.Steps[i].String()}
			if err != nil {
				var se *derive.StepError
				p.err, p.failed = err.Error(), i
				if errors.As(err, &se) {
					p.err = deadline.Name(se.Err).Error()
				}
				p.steps = append(p.steps, st)
				return false
			}
			st.size = len(out)
			st.entropy, st.printable = derive.Score(out[:min(len(out), recipeScoreMax)])
			p.steps = append(p.steps, st)
			if i == len(r.Steps)-1 {
				p.size = len(out)
				p.head = slices.Clone(out[:min(len(out), recipeHead)])
				p.format = format.Sniff(out)
			}
			return true
		})
	}); err != nil {
		p.err, p.failed = err.Error(), max(len(p.steps)-1, 0)
	}
	return p
}

func (a *App) applyRecipePreview(m recipePreviewMsg) tea.Cmd {
	e := a.recipeEd
	if e == nil || e.parent != m.parent {
		return nil
	}
	e.running = false
	if m.prev.gen == e.gen {
		e.prev = m.prev
		return nil
	}
	if e.stale && e.perr == nil { // the line moved on while this ran
		e.gen--
		return a.recipeChanged()
	}
	return nil
}

// recipeReady is the parsed tail when the editor's recipe can be opened
// or saved, and otherwise why not.
func (e *recipeEditor) ready() (string, error) {
	if e.perr != nil {
		return "", e.perr
	}
	tail := strings.TrimSpace(e.text)
	if tail == "" {
		return "", nil
	}
	r, err := derive.Parse(tail)
	if err != nil {
		return "", err
	}
	return r.String(), nil
}

// openRecipe is Enter: the recipe's output as a derived buffer.
func (a *App) openRecipe() tea.Cmd {
	e := a.recipeEd
	tail, err := e.ready()
	if err != nil {
		a.status = err.Error()
		return nil
	}
	if e.prev != nil && e.prev.gen == e.gen && e.prev.err != "" {
		a.status = fmt.Sprintf("step %d fails: %s", e.prev.failed+1, e.prev.err)
		return nil
	}
	t := a.tabWith(e.parent)
	a.recipeEd = nil
	if t == nil {
		return nil
	}
	if tail != "" {
		a.recipes.last = lastRecipe{tail: tail, noScan: !e.scan}
	}
	return a.deriveRecipe(t, derive.Join(e.off, e.n, tail), "", !e.scan)
}

// saveRecipe is Ctrl-S: the typed steps to recipes/<name>.toml. A recipe
// loaded with its own slice keeps it.
func (a *App) saveRecipe() tea.Cmd {
	e := a.recipeEd
	tail, err := e.ready()
	switch {
	case err != nil:
		a.status = err.Error()
		return nil
	case tail == "":
		a.status = "nothing to save: type the steps after the slice first"
		return nil
	case !derive.ValidID(e.name):
		e.field = recName
		a.status = "name the recipe to save it (letters, digits, . _ -)"
		return nil
	case a.recipes.dir == "":
		a.status = "no staticbench home, recipes cannot be saved"
		return nil
	}
	s := &derive.Saved{ID: e.name, Recipe: tail, AutoScan: e.scan}
	if e.fixed {
		s.Recipe = derive.Join(e.off, e.n, tail)
	}
	if old, ok := a.recipes.set.Get(s.ID); ok {
		s.Description = old.Description
	}
	if err := s.Validate(); err != nil {
		a.status = err.Error()
		return nil
	}
	_, over := a.recipes.set.Get(s.ID)
	dir := a.recipes.dir
	a.status = "saving recipe " + s.ID + "…"
	return func() tea.Msg {
		path, err := derive.Save(dir, s)
		return recipeSavedMsg{s: s, path: path, err: err, over: over}
	}
}

func (a *App) applyRecipeSaved(m recipeSavedMsg) {
	if m.err != nil {
		a.status = "recipe not saved: " + m.err.Error()
		return
	}
	m.s.Path = m.path
	a.recipes.set.Put(m.s)
	verb := "saved"
	if m.over {
		verb = "replaced"
	}
	a.status = fmt.Sprintf("%s recipes/%s.toml (g R or the menu applies it)", verb, m.s.ID)
}

// insert adds s to the focused text field at the cursor.
func (e *recipeEditor) insert(s string) bool {
	switch e.field {
	case recRecipe:
		s = clipRunes(s, maxRecipeText-len(e.text))
		if s == "" {
			return false
		}
		e.text = e.text[:e.cur] + s + e.text[e.cur:]
		e.cur += len(s)
		return true
	case recName:
		e.name += clipRunes(strings.ReplaceAll(s, " ", "-"), maxRecipeName-len(e.name))
	}
	return false
}

func dropLastRune(s string) string {
	_, n := utf8.DecodeLastRuneInString(s)
	return s[:len(s)-n]
}

func (a *App) recipeKey(m tea.KeyPressMsg) tea.Cmd {
	e := a.recipeEd
	changed := false
	switch k := m.String(); k {
	case "esc":
		a.recipeEd = nil
		a.status = "recipe editor closed"
	case "enter":
		return a.openRecipe()
	case "ctrl+s":
		return a.saveRecipe()
	case "tab", "down":
		e.field = (e.field + 1) % recFields
	case "shift+tab", "up":
		e.field = (e.field + recFields - 1) % recFields
	case "left", "right":
		switch e.field {
		case recRecipe:
			if k == "left" && e.cur > 0 {
				_, n := utf8.DecodeLastRuneInString(e.text[:e.cur])
				e.cur -= n
			} else if k == "right" && e.cur < len(e.text) {
				_, n := utf8.DecodeRuneInString(e.text[e.cur:])
				e.cur += n
			}
		case recScan:
			e.scan = !e.scan
		}
	case "home", "ctrl+a":
		e.cur = 0
	case "end", "ctrl+e":
		e.cur = len(e.text)
	case "backspace":
		switch e.field {
		case recRecipe:
			if e.cur > 0 {
				_, n := utf8.DecodeLastRuneInString(e.text[:e.cur])
				e.text = e.text[:e.cur-n] + e.text[e.cur:]
				e.cur -= n
				changed = true
			}
		case recName:
			e.name = dropLastRune(e.name)
		}
	case "delete":
		if e.field == recRecipe && e.cur < len(e.text) {
			_, n := utf8.DecodeRuneInString(e.text[e.cur:])
			e.text = e.text[:e.cur] + e.text[e.cur+n:]
			changed = true
		}
	case "ctrl+u":
		switch e.field {
		case recRecipe:
			changed = e.text != ""
			e.text, e.cur = "", 0
		case recName:
			e.name = ""
		}
	case "space":
		if e.field == recScan {
			e.scan = !e.scan
		} else {
			changed = e.insert(" ")
		}
	default:
		if m.Text != "" && m.Mod&^tea.ModShift == 0 {
			changed = e.insert(m.Text)
		}
	}
	if changed {
		return a.recipeChanged()
	}
	return nil
}

// recipePaste inserts pasted text (one line) at the cursor.
func (a *App) recipePaste(s string) tea.Cmd {
	if a.recipeEd.insert(s) {
		return a.recipeChanged()
	}
	return nil
}

func (a *App) recipePress(m tea.Mouse) tea.Cmd {
	e := a.recipeEd
	if !e.rect.Contains(m.X, m.Y) {
		a.recipeEd = nil // a click outside closes the overlay
		a.status = "recipe editor closed"
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	for _, h := range e.hits {
		if m.Y != h.y || m.X < h.x0 || m.X >= h.x1 {
			continue
		}
		switch h.field {
		case -1:
			return a.openRecipe()
		case -2:
			a.recipeEd = nil
			a.status = "recipe editor closed"
		case -3:
			return a.saveRecipe()
		case recScan:
			e.field, e.scan = recScan, !e.scan
		default:
			e.field = h.field
		}
		return nil
	}
	if m.Y == e.textY && m.X >= e.textX { // a click in the line moves the cursor
		e.field = recRecipe
		col := m.X - e.textX
		if e.cur >= e.textOff && col > ansi.StringWidth(e.text[e.textOff:e.cur]) {
			col-- // past the cursor bar, which takes a cell
		}
		e.cur = e.textOff + byteAtCol(e.text[e.textOff:], col)
	}
	return nil
}

// byteAtCol is the byte offset in s of the rune at display column col
// (len(s) past the end).
func byteAtCol(s string, col int) int {
	w := 0
	for i, r := range s {
		if w >= col {
			return i
		}
		w += ansi.StringWidth(string(r))
	}
	return len(s)
}

// stepStart is where the step the cursor is in begins: after the last
// "|" before the cursor that is not inside a "text".
func (e *recipeEditor) stepStart() int {
	seg := e.text[:e.cur]
	inQuote := false
	start := 0
	for i := 0; i < len(seg); i++ {
		switch seg[i] {
		case '\\':
			if inQuote {
				i++
			}
		case '"':
			inQuote = !inQuote
		case '|':
			if !inQuote {
				start = i + 1
			}
		}
	}
	return start
}

// stepAt is the transform of the step the cursor is in, for the hint
// line: the name before the cursor's "(" or after its last "|".
func (e *recipeEditor) stepAt() (*transform.Spec, bool) {
	rest := strings.TrimLeft(e.text[e.stepStart():], " ")
	end := 0
	// "." and "-" are in a plugin transform's name (plugin.my-xf).
	for end < len(rest) && (rest[end] == '_' || rest[end] == '.' || rest[end] == '-' || rest[end] >= '0' && rest[end] <= '9' || rest[end] >= 'a' && rest[end] <= 'z' || rest[end] >= 'A' && rest[end] <= 'Z') {
		end++
	}
	return transform.Lookup(strings.ToLower(rest[:end]))
}

// paramAt is the step the cursor is in and which of its parameters the
// cursor is writing: the one named before an "=", or the one whose turn
// it is by position. -1 when the cursor is not between the step's
// brackets or the parameter is not one the step has.
func (e *recipeEditor) paramAt() (*transform.Spec, int) {
	spec, ok := e.stepAt()
	if !ok {
		return nil, -1
	}
	seg := e.text[e.stepStart():e.cur]
	open := strings.IndexByte(seg, '(')
	if open < 0 {
		return spec, -1
	}
	// The values before the cursor's, as the parser takes them: a named
	// one is its parameter's, the others fill the parameters in order.
	given := map[string]bool{}
	positional := 0
	take := func(arg string) {
		if name, _, named := strings.Cut(arg, "="); named && !strings.Contains(name, `"`) {
			given[strings.ToLower(strings.TrimSpace(name))] = true
		} else if positional < len(spec.Params) {
			given[spec.Params[positional].Name] = true
			positional++
		}
	}
	arg, inQuote := open+1, false
	for i := open + 1; i < len(seg); i++ {
		switch seg[i] {
		case '\\':
			if inQuote {
				i++
			}
		case '"':
			inQuote = !inQuote
		case ',':
			if !inQuote {
				take(seg[arg:i])
				arg = i + 1
			}
		case ')':
			if !inQuote {
				return spec, -1
			}
		}
	}
	if name, _, named := strings.Cut(seg[arg:], "="); named && !strings.Contains(name, `"`) {
		name = strings.ToLower(strings.TrimSpace(name))
		for i, p := range spec.Params {
			if p.Name == name {
				return spec, i
			}
		}
		return spec, -1
	}
	if positional >= len(spec.Params) || given[spec.Params[positional].Name] {
		return spec, -1
	}
	return spec, positional
}

// paramWritten is how a parameter's value is typed, for its row under
// the recipe: a Word's names with the default first.
func paramWritten(p transform.Param) string {
	switch p.Kind {
	case transform.Int:
		return "number"
	case transform.Float:
		return "number, 0.5"
	case transform.Word:
		return strings.Join(p.Values, " | ")
	}
	return `0x… "text" @offset+len`
}

// stepText is what a menu or the palette types for a step: the name,
// and for a step whose first parameter must be given the bracket and
// that parameter's name, so the cursor is where its value goes.
func stepText(sp *transform.Spec) string {
	if len(sp.Params) > 0 && sp.Params[0].Required {
		return sp.Name + "(" + sp.Params[0].Name + "="
	}
	return sp.Name
}

// parseError is the line that says where the typed text stops parsing.
func (e *recipeEditor) parseError() string {
	col := e.perr.Pos - len(e.lead())
	if col < 0 {
		return e.perr.Msg
	}
	return fmt.Sprintf("column %d: %s", col+1, e.perr.Msg)
}

// hint is the line under the recipe: the step under the cursor, or the
// transforms there are. The step's parameters have rows of their own
// under it and a parse error is where the steps are listed, so what a
// step takes stays on the screen while it is being typed.
func (e *recipeEditor) hint() string {
	if s, ok := e.stepAt(); ok {
		return s.Usage() + " · " + s.Help
	}
	return "steps joined by | : " + strings.Join(transform.Names(), " ")
}

// recipeLayer draws the editor as an overlay near the top, like the note
// editor: the recipe line and its hint, the steps with their scores, the
// result's first bytes, the save fields and the buttons.
func (a *App) recipeLayer() *layer {
	e := a.recipeEd
	tk := a.tk
	w := min(96, a.w-2)
	inner := max(w-2, 4)
	x, y := (a.w-w)/2, a.headRows()+1

	// Rows: recipe 2 + hint 1 + the step's parameters + rule 1 + steps +
	// hex + rule 1 + save 1 + buttons 1, inside the two borders.
	const fixedRows = 9
	room := a.h - y - fixedRows
	if room < 2 {
		y = 0
		room = a.h - fixedRows
	}
	room = max(room, 1)
	// The step's parameters, one each: its name (with ? when it can be
	// left out), how its value is typed and what it is, on two rows when
	// one is not enough. The one the cursor is writing is marked.
	spec, at := e.paramAt()
	type paramRow struct {
		name, kind string
		help       []string
		marked     bool
	}
	var params []paramRow
	nameW, kindW, paramRows := 0, 0, 0
	if spec != nil {
		for _, p := range spec.Params {
			nameW = max(nameW, len(p.Name)+1)
			kindW = max(kindW, ansi.StringWidth(paramWritten(p)))
		}
		nameW, kindW = min(nameW, 16), min(kindW, 24)
		helpW := max(inner-nameW-kindW-8, 8)
		for i, p := range spec.Params {
			r := paramRow{name: p.Name, kind: paramWritten(p), marked: i == at, help: []string{""}}
			if !p.Required {
				r.name += "?"
			}
			if p.Help != "" {
				r.help = wrapWords(p.Help, helpW)
			}
			if len(r.help) > 2 {
				r.help = append(r.help[:1], ansi.Truncate(strings.Join(r.help[1:], " "), helpW, "…"))
			}
			if paramRows+len(r.help) > room-3 {
				break
			}
			params = append(params, r)
			paramRows += len(r.help)
		}
		room -= paramRows
	}
	var steps []recipeStep
	var prev *recipePreview
	if e.prev != nil && e.perr == nil {
		prev = e.prev
		steps = prev.steps
	}
	hexRows := 0
	if prev != nil && prev.err == "" {
		hexRows = min((len(prev.head)+15)/16, 4, max(room-min(len(steps), room), 0))
	}
	stepRows := max(min(len(steps), room-hexRows), 1)
	h := fixedRows + paramRows + stepRows + hexRows
	e.rect = layout.Rect{X: x, Y: y, W: w, H: h}
	e.hits = e.hits[:0]
	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }

	var b strings.Builder
	t := a.tabWith(e.parent)
	title := fmt.Sprintf(" Recipe · %s @%#x+%#x ", shortID(t), e.off, e.n)
	title = ansi.Truncate(title, max(inner-1, 0), "…")
	b.WriteString(border("┌─") + tk.Render(theme.TitleFocus, title) +
		border(strings.Repeat("─", max(inner-1-ansi.StringWidth(title), 0))+"┐"))

	type seg struct {
		role  theme.Role
		text  string
		field int
		click bool
	}
	// The body is built whole and cut to the screen at the end, so a
	// terminal too short for it still gets a frame that fits.
	var body []string
	row := 0
	line := func(segs ...seg) {
		var l strings.Builder
		col := 0
		for _, s := range segs {
			txt := ansi.Truncate(s.text, max(inner-col, 0), "")
			if txt == "" {
				continue
			}
			if s.click {
				e.hits = append(e.hits, editorHit{y: y + 1 + row, x0: x + 1 + col, x1: x + 1 + col + ansi.StringWidth(txt), field: s.field})
			}
			l.WriteString(tk.Render(s.role, txt))
			col += ansi.StringWidth(txt)
		}
		body = append(body, border("│")+l.String()+tk.Render(theme.Text, strings.Repeat(" ", max(inner-col, 0)))+border("│"))
		row++
	}
	rule := func() {
		body = append(body, border("├"+strings.Repeat("─", inner)+"┤"))
		row++
	}
	mark := func(field int) string {
		if e.field == field {
			return "▸ "
		}
		return "  "
	}

	// The fixed slice, then the typed steps with the cursor, scrolled so
	// the cursor stays in view.
	line(seg{role: theme.Dim, text: "  " + e.lead()})
	roomText := max(inner-3, 1)
	shown, off := e.text, 0
	if e.field == recRecipe {
		shown = e.text[:e.cur] + "▏" + e.text[e.cur:]
	}
	if cw := ansi.StringWidth(e.text[:e.cur]) + 1; cw > roomText {
		cut := cw - roomText
		for off < e.cur && ansi.StringWidth(e.text[:off]) < cut {
			_, n := utf8.DecodeRuneInString(e.text[off:])
			off += n
		}
		shown = shown[off:]
	}
	e.textX, e.textY, e.textOff = x+1+2, y+1+row, off
	textRole := theme.Text
	if e.text == "" && e.field != recRecipe {
		shown, textRole = "(no steps: the slice alone)", theme.Dim
	}
	line(seg{role: theme.Text, text: mark(recRecipe)}, seg{role: textRole, text: shown})
	line(seg{role: theme.Dim, text: "  " + ansi.Truncate(e.hint(), max(inner-2, 0), "…")})
	for _, p := range params {
		lead, nameRole, restRole := "    ", theme.Dim, theme.Dim
		if p.marked {
			lead, nameRole, restRole = "  ▸ ", theme.Tag, theme.Text
		}
		for i, h := range p.help {
			name, kind := p.name, p.kind
			if i > 0 {
				lead, name, kind = "    ", "", ""
			}
			line(seg{role: nameRole, text: lead + pad(ansi.Truncate(name, nameW, "…"), nameW) + "  "},
				seg{role: restRole, text: pad(ansi.Truncate(kind, kindW, "…"), kindW) + "  " + h})
		}
	}
	rule()

	// The steps: the last stepRows of them, each with its output's size,
	// entropy and printable share.
	switch {
	case e.perr != nil:
		line(seg{role: theme.LintError, text: "  " + ansi.Truncate(e.parseError(), max(inner-2, 0), "…")})
		stepRows--
	case prev == nil:
		line(seg{role: theme.Dim, text: "  running…"})
		stepRows--
	default:
		first := max(len(steps)-stepRows, 0)
		for i := first; i < len(steps); i++ {
			st := steps[i]
			lead := fmt.Sprintf("%3d ", i+1)
			if prev.err != "" && i == prev.failed {
				msg := ansi.Truncate(st.label+": "+prev.err, max(inner-len(lead), 0), "…")
				line(seg{role: theme.Dim, text: lead}, seg{role: theme.LintError, text: msg})
				stepRows--
				continue
			}
			stats := fmt.Sprintf("%10s  H %4.2f  text %3.0f%%", views.Commas(st.size)+" B", st.entropy, st.printable*100)
			if i == len(steps)-1 && prev.err == "" {
				stats += "  " + formatName(prev.format)
			}
			label := ansi.Truncate(st.label, max(inner-len(lead)-ansi.StringWidth(stats)-2, 4), "…")
			gap := max(inner-len(lead)-ansi.StringWidth(label)-ansi.StringWidth(stats)-1, 1)
			role := theme.EntropyLow
			if st.entropy >= 7 {
				role = theme.EntropyHigh
			}
			line(seg{role: theme.Dim, text: lead}, seg{role: theme.Text, text: label},
				seg{role: theme.Text, text: strings.Repeat(" ", gap)}, seg{role: role, text: stats})
			stepRows--
		}
	}
	for ; stepRows > 0; stepRows-- {
		line()
	}
	for r := range hexRows {
		chunk := prev.head[r*16 : min(r*16+16, len(prev.head))]
		var hx, as strings.Builder
		for i, c := range chunk {
			if i == 8 {
				hx.WriteByte(' ')
			}
			fmt.Fprintf(&hx, "%02x ", c)
			if c >= 0x20 && c < 0x7f {
				as.WriteByte(c)
			} else {
				as.WriteByte('.')
			}
		}
		line(seg{role: theme.Dim, text: fmt.Sprintf("  %06x  ", r*16)},
			seg{role: theme.Text, text: fmt.Sprintf("%-50s", hx.String())}, seg{role: theme.String, text: as.String()})
	}
	rule()

	// The save fields.
	field := func(id int, label, val string) []seg {
		role := theme.Text
		if e.field == id {
			val += "▏"
		} else if val == "" {
			val, role = "—", theme.Dim
		}
		return []seg{{role: theme.Text, text: mark(id) + label + " ", field: id, click: true}, {role: role, text: val, field: id, click: true}, {role: theme.Text, text: "  "}}
	}
	scan, scanRole := "[on]", theme.Tag
	if !e.scan {
		scan = "[off]"
	}
	if e.field == recScan {
		scanRole = theme.Cursor
	}
	save := append(field(recName, "save as", e.name), seg{role: theme.Text, text: mark(recScan) + "scan ", field: recScan, click: true}, seg{role: scanRole, text: scan, field: recScan, click: true})
	line(save...)
	line(seg{role: theme.Text, text: "  "},
		seg{role: theme.StatusKey, text: "[enter] open", field: -1, click: true},
		seg{role: theme.Text, text: "  "},
		seg{role: theme.StatusKey, text: "[ctrl+s] save", field: -3, click: true},
		seg{role: theme.Text, text: "  "},
		seg{role: theme.StatusKey, text: "[esc] cancel", field: -2, click: true},
		seg{role: theme.Dim, text: "  tab: next field  @offset+len reads the parent"})
	if keep := max(a.h-y-2, 1); len(body) > keep {
		body = body[:keep]
		e.hits = slices.DeleteFunc(e.hits, func(h editorHit) bool { return h.y > y+keep })
	}
	e.rect.H = len(body) + 2
	b.WriteString("\n" + strings.Join(body, "\n"))
	b.WriteString("\n" + border("└"+strings.Repeat("─", inner)+"┘"))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(30).ID("recipe-editor")
}
