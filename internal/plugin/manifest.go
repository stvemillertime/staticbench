// Package plugin is the plugin host:
// what a plugin is on disk (a folder with a
// plugin.toml), which ones are installed, and the running of one as a
// supervised child process that is spoken to in JSON-RPC 2.0 over its
// standard input and output (internal/rpc).
//
// A plugin is somebody's executable and is handed sample bytes, so
// nothing here decides to run one: the callers start only the plugins
// the analyst switched on (config.UI.Plugins). Start returns a process
// that has shaken hands; every way a plugin can go wrong after that (no
// answer in time, exit, a message over the limit, output that is not
// JSON-RPC, too much memory) stops the process and is a *Fault whose
// text is for the analyst.
//
// The kinds' own calls (a transform's apply, an engine's analyze, a
// view's render) are made by the packages that use plugins, through
// Proc.Call.
package plugin

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"staticbench/internal/tomlsafe"
)

// API is the protocol version this host speaks: a manifest's api and a
// plugin's answer to initialize must both be it.
const API = "1"

// ManifestName is the manifest's file name in a plugin's folder.
const ManifestName = "plugin.toml"

// Kind is what a plugin adds.
type Kind string

// The kinds M5 builds. The LLM provider and the exporter come with M4.
const (
	View      Kind = "view"
	Engine    Kind = "engine"
	Transform Kind = "transform"
)

// Kinds lists the kinds.
func Kinds() []Kind { return []Kind{View, Engine, Transform} }

// Runtime is how a plugin runs.
type Runtime string

const (
	// Exec is a program started as a child process.
	Exec Runtime = "exec"
	// WASM is a WebAssembly module (transforms only), run with no file
	// system and no network.
	WASM Runtime = "wasm"
)

// The limits a manifest gets when it names none, and the most it may ask.
const (
	DefaultMemoryMB  = 256
	DefaultTimeoutMS = 5000
	MaxMemoryMB      = 4096
	MaxTimeoutMS     = 10 * 60 * 1000
)

const maxManifestSize = 64 << 10

// Manifest is a plugin.toml.
type Manifest struct {
	Name    string  `toml:"name"`
	Version string  `toml:"version"`
	About   string  `toml:"about"` // one line: what it is, for the Settings row
	Kind    Kind    `toml:"kind"`
	Runtime Runtime `toml:"runtime"`
	Entry   string  `toml:"entry"` // the program or module, a path inside the folder
	API     string  `toml:"api"`
	Limits  Limits  `toml:"limits"`
	UI      UI      `toml:"ui"`
	Params  []Param `toml:"params"`
	Engine  Covers  `toml:"engine"`
	View    Tab     `toml:"view"`
	// Glossary is what a view's own words mean: the hover box and
	// Explain answer from it.
	Glossary []Term `toml:"glossary"`

	// Dir is the plugin's folder; Load sets it.
	Dir string `toml:"-"`
}

// Limits are what one call to the plugin may use.
type Limits struct {
	MemoryMB  int `toml:"memory_mb"`
	TimeoutMS int `toml:"timeout_ms"`
}

// Timeout is the time one call may take.
func (l Limits) Timeout() time.Duration { return time.Duration(l.TimeoutMS) * time.Millisecond }

// UI is where the plugin is offered on screen.
type UI struct {
	Menu     string `toml:"menu"`
	Shortcut string `toml:"shortcut"`
}

// Covers is what an engine plugin is asked to analyze: the file formats
// and architectures it names, or every buffer when it names none. The
// names are the ones buffer.info answers with ("pe", "elf", "macho",
// "pdf"…; "x86", "x86_64", "arm", "arm64").
type Covers struct {
	Formats []string `toml:"formats"`
	Archs   []string `toml:"archs"`
}

// Tab is a view plugin's tab of Analysis.
type Tab struct {
	// Title is the tab's label; the plugin's name when it is left out.
	Title string `toml:"title"`
	// Follows names what the view is drawn again for: "selection" (the
	// analyst moved in the hex view) and "evidence" (an engine brought
	// more). A view that follows nothing is drawn when it is first
	// shown, when its size changes and when the analyst asks.
	Follows []string `toml:"follows"`
}

// FollowsSelection reports whether the view is drawn again when the
// selection moves.
func (t Tab) FollowsSelection() bool { return slices.Contains(t.Follows, "selection") }

// FollowsEvidence reports whether the view is drawn again when the
// buffer's evidence changes.
func (t Tab) FollowsEvidence() bool { return slices.Contains(t.Follows, "evidence") }

// Term is one entry of a view plugin's glossary: a word, a letter or a
// mark the view draws, and what it means.
type Term struct {
	Term string `toml:"term"`
	Text string `toml:"text"`
}

// The most a view's manifest may say.
const (
	MaxTitle    = 16  // cells of a tab's label
	MaxTerms    = 64  // glossary entries
	MaxTermLen  = 32  // bytes of a term
	MaxTermText = 400 // bytes of what it means
)

// TabTitle is the label of a view plugin's tab: its [view] title, or its
// name.
func (m *Manifest) TabTitle() string {
	if m.View.Title != "" {
		return m.View.Title
	}
	return m.Name
}

// KeySpace is the plugin's name as it is written in its evidence keys,
// feature:plugin.<keyspace>.<path>=<value>: the name with every - as _,
// since a key's path has no - in it.
func KeySpace(name string) string { return strings.ReplaceAll(name, "-", "_") }

// KeyPrefix is what every evidence key of the engine plugin name starts
// with.
func KeyPrefix(name string) string { return "feature:plugin." + KeySpace(name) + "." }

// Source is the Source of an engine plugin's evidence, and the engine
// slot it fills: "plugin.<name>".
func Source(name string) string { return "plugin." + name }

// Param is a value the analyst gives a transform.
type Param struct {
	Name    string `toml:"name"`
	Type    string `toml:"type"` // "int", "float", "bool", "string" or "bytes"
	About   string `toml:"about"`
	Default any    `toml:"default"`
	Min     any    `toml:"min"`
	Max     any    `toml:"max"`
}

var (
	nameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	versionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}$`)
	paramRE   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	coverRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

// ValidName reports whether name can be a plugin's name: lower-case
// letters, digits, - and _, 32 at most. It is the folder's name, the name
// in ui.toml and the namespace of the plugin's evidence keys.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Parse reads a plugin.toml's text and checks everything that can be
// checked without the folder. name is the folder's name, which the
// manifest's name must be.
func Parse(name string, text []byte) (*Manifest, error) {
	if len(text) > maxManifestSize {
		return nil, fmt.Errorf("larger than %d bytes", maxManifestSize)
	}
	m := &Manifest{}
	md, err := tomlsafe.Decode(text, m)
	if err != nil {
		return nil, err
	}
	if un := md.Undecoded(); len(un) > 0 {
		keys := make([]string, len(un))
		for i, k := range un {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("unknown key %s", strings.Join(keys, ", "))
	}
	if err := m.validate(name); err != nil {
		return nil, err
	}
	return m, nil
}

func oneLine(what, s string, most int) error {
	if len(s) > most {
		return fmt.Errorf("%s is longer than %d bytes", what, most)
	}
	for _, r := range s {
		if r < ' ' || r == 0x7f {
			return fmt.Errorf("%s has a control character in it", what)
		}
	}
	return nil
}

func (m *Manifest) validate(name string) error {
	switch {
	case m.Name == "":
		return errors.New(`no name (name = "` + name + `")`)
	case !ValidName(m.Name):
		return fmt.Errorf("name = %q: a plugin's name is lower-case letters, digits, - and _ (32 at most)", m.Name)
	case m.Name != name:
		return fmt.Errorf("name = %q, but the folder is %s", m.Name, name)
	case m.Version == "":
		return errors.New(`no version (version = "0.1.0")`)
	case !versionRE.MatchString(m.Version):
		return fmt.Errorf(`version = %q: a version is letters, digits and . + - _ (32 at most), such as "0.1.0"`, m.Version)
	case m.API == "":
		return fmt.Errorf(`no api (api = %q)`, API)
	case m.API != API:
		return fmt.Errorf("api = %q: this staticbench speaks api %s", m.API, API)
	case !slices.Contains(Kinds(), m.Kind):
		return fmt.Errorf("kind = %q: the kinds are view, engine and transform", m.Kind)
	case m.Runtime != Exec && m.Runtime != WASM:
		return fmt.Errorf(`runtime = %q: it is "exec" (a program) or "wasm" (a WebAssembly module)`, m.Runtime)
	case m.Runtime == WASM && m.Kind != Transform:
		return fmt.Errorf("runtime = \"wasm\" is for transforms; a %s plugin is a program (runtime = \"exec\")", m.Kind)
	}
	if err := checkEntry(m.Entry); err != nil {
		return err
	}
	for _, f := range [][2]string{{"about", m.About}, {"ui.menu", m.UI.Menu}, {"ui.shortcut", m.UI.Shortcut}} {
		if err := oneLine(f[0], f[1], 120); err != nil {
			return err
		}
	}
	if m.Limits.MemoryMB == 0 {
		m.Limits.MemoryMB = DefaultMemoryMB
	}
	if m.Limits.TimeoutMS == 0 {
		m.Limits.TimeoutMS = DefaultTimeoutMS
	}
	if v := m.Limits.MemoryMB; v < 1 || v > MaxMemoryMB {
		return fmt.Errorf("limits.memory_mb = %d: it is 1 to %d", v, MaxMemoryMB)
	}
	if v := m.Limits.TimeoutMS; v < 1 || v > MaxTimeoutMS {
		return fmt.Errorf("limits.timeout_ms = %d: it is 1 to %d (ten minutes)", v, MaxTimeoutMS)
	}
	if m.Kind == Engine && m.Name[0] >= '0' && m.Name[0] <= '9' {
		return fmt.Errorf("name = %q: an engine's name is written in its evidence keys (feature:plugin.<name>.…), and a part of a key cannot start with a digit", m.Name)
	}
	if m.Kind != Engine && (len(m.Engine.Formats) > 0 || len(m.Engine.Archs) > 0) {
		return fmt.Errorf("[engine] is for engine plugins, and this is a %s", m.Kind)
	}
	for _, l := range []struct {
		what string
		vals []string
	}{{"engine.formats", m.Engine.Formats}, {"engine.archs", m.Engine.Archs}} {
		if len(l.vals) > 32 {
			return fmt.Errorf("%s has %d names: 32 at most", l.what, len(l.vals))
		}
		for _, v := range l.vals {
			if !coverRE.MatchString(v) {
				return fmt.Errorf("%s: %q is not a name (lower-case letters, digits, - and _, such as \"pe\" or \"x86_64\")", l.what, v)
			}
		}
	}
	if err := m.validateView(); err != nil {
		return err
	}
	if len(m.Params) > 32 {
		return fmt.Errorf("%d params: 32 at most", len(m.Params))
	}
	seen := map[string]bool{}
	for i := range m.Params {
		p := &m.Params[i]
		if !paramRE.MatchString(p.Name) {
			return fmt.Errorf("params[%d].name = %q: a parameter's name is a lower-case letter, then letters, digits and _ (32 at most)", i, p.Name)
		}
		if seen[p.Name] {
			return fmt.Errorf("the parameter %s is there twice", p.Name)
		}
		seen[p.Name] = true
		if err := p.validate(); err != nil {
			return fmt.Errorf("parameter %s: %w", p.Name, err)
		}
	}
	return nil
}

// validateView checks [view] and [[glossary]], which are a view's.
func (m *Manifest) validateView() error {
	if m.Kind != View {
		switch {
		case m.View.Title != "" || len(m.View.Follows) > 0:
			return fmt.Errorf("[view] is for view plugins, and this is a %s", m.Kind)
		case len(m.Glossary) > 0:
			return fmt.Errorf("[[glossary]] is for view plugins, and this is a %s", m.Kind)
		}
		return nil
	}
	t := m.View.Title
	if err := oneLine("view.title", t, 4*MaxTitle); err != nil {
		return err
	}
	if t != strings.TrimSpace(t) || utf8.RuneCountInString(t) > MaxTitle || strings.ContainsAny(t, "│×") {
		return fmt.Errorf("view.title = %q: a tab's title is %d characters at most, with no space at its ends", t, MaxTitle)
	}
	for _, f := range m.View.Follows {
		if f != "selection" && f != "evidence" {
			return fmt.Errorf(`view.follows: %q: a view follows "selection", "evidence", both or nothing`, f)
		}
	}
	if len(m.Glossary) > MaxTerms {
		return fmt.Errorf("%d glossary entries: %d at most", len(m.Glossary), MaxTerms)
	}
	seen := map[string]bool{}
	for i, g := range m.Glossary {
		what := fmt.Sprintf("glossary[%d]", i)
		if err := oneLine(what+".term", g.Term, MaxTermLen); err != nil {
			return err
		}
		if err := oneLine(what+".text", g.Text, MaxTermText); err != nil {
			return err
		}
		switch {
		case g.Term == "" || g.Term != strings.TrimSpace(g.Term):
			return fmt.Errorf("%s.term = %q: a term is the word or mark as the view draws it, with no space at its ends", what, g.Term)
		case strings.TrimSpace(g.Text) == "":
			return fmt.Errorf("the glossary entry %q has no text: say what it means", g.Term)
		case seen[g.Term]:
			return fmt.Errorf("the glossary entry %q is there twice", g.Term)
		}
		seen[g.Term] = true
	}
	return nil
}

// checkEntry holds entry to a path inside the plugin's folder.
func checkEntry(entry string) error {
	switch {
	case entry == "":
		return errors.New("no entry (the program or module to run, a file in this folder)")
	case len(entry) > 255 || strings.ContainsRune(entry, 0):
		return errors.New("entry is not a file name")
	case filepath.IsAbs(entry) || strings.HasPrefix(entry, "/") || strings.HasPrefix(entry, `\`) || strings.Contains(entry, ":"):
		return fmt.Errorf("entry = %q: it is a path inside the plugin's folder, not an absolute one", entry)
	}
	for part := range strings.SplitSeq(filepath.ToSlash(entry), "/") {
		if part == ".." {
			return fmt.Errorf("entry = %q: it cannot leave the plugin's folder", entry)
		}
	}
	return nil
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case int64:
		return float64(n), true
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	}
	return 0, false
}

func (p *Param) validate() error {
	if err := oneLine("about", p.About, 120); err != nil {
		return err
	}
	numeric := p.Type == "int" || p.Type == "float"
	switch p.Type {
	case "int", "float", "bool", "string", "bytes":
	default:
		return fmt.Errorf("type = %q: it is int, float, bool, string or bytes", p.Type)
	}
	if !numeric && (p.Min != nil || p.Max != nil) {
		return fmt.Errorf("min and max are for int and float, not %s", p.Type)
	}
	lo, hi := math.Inf(-1), math.Inf(1)
	for i, v := range []any{p.Min, p.Max} {
		if v == nil {
			continue
		}
		n, ok := number(v)
		if _, isInt := v.(int64); !ok || p.Type == "int" && !isInt {
			return fmt.Errorf("%s = %v is not %s", []string{"min", "max"}[i], v, article(p.Type))
		}
		if i == 0 {
			lo = n
		} else {
			hi = n
		}
	}
	if lo > hi {
		return fmt.Errorf("min %v is over max %v", p.Min, p.Max)
	}
	if p.Default == nil {
		return nil
	}
	ok := false
	switch d := p.Default.(type) {
	case int64:
		ok = numeric
	case float64:
		ok = p.Type == "float" && !math.IsNaN(d) && !math.IsInf(d, 0)
	case bool:
		ok = p.Type == "bool"
	case string:
		// A bytes parameter's default is written as text and is its bytes.
		ok = (p.Type == "string" || p.Type == "bytes") && len(d) <= 4096
	}
	if !ok {
		return fmt.Errorf("default = %v is not %s", p.Default, article(p.Type))
	}
	if n, isNum := number(p.Default); isNum && (n < lo || n > hi) {
		return fmt.Errorf("default = %v is outside min and max", p.Default)
	}
	return nil
}

func article(typ string) string {
	switch typ {
	case "int":
		return "an int"
	case "bytes":
		return "bytes (written as text)"
	}
	return "a " + typ
}

// Load reads the plugin in dir: its manifest, and the entry it names,
// which must be a file inside the folder (a program for exec). The
// result's Dir is dir, made absolute.
func Load(dir string) (*Manifest, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(abs, ManifestName)
	st, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("no %s in it", ManifestName)
	case err != nil:
		return nil, err
	case !st.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a file", ManifestName)
	case st.Size() > maxManifestSize:
		return nil, fmt.Errorf("%s is larger than %d bytes", ManifestName, maxManifestSize)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m, err := Parse(filepath.Base(abs), text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ManifestName, err)
	}
	m.Dir = abs
	if err := m.checkEntryFile(); err != nil {
		return nil, err
	}
	return m, nil
}

// MaxModule is the largest wasm module that is read.
const MaxModule = 64 << 20

// ReadEntry reads the entry file, checked as Load checks it: a wasm
// plugin's module. The file's time and size come with it, so a caller
// that keeps what it made of the bytes can tell a rebuilt one.
func (m *Manifest) ReadEntry() ([]byte, fs.FileInfo, error) {
	if err := m.checkEntryFile(); err != nil {
		return nil, nil, err
	}
	st, err := m.StatEntry()
	if err != nil {
		return nil, nil, err
	}
	if st.Size() > MaxModule {
		return nil, nil, fmt.Errorf("the entry %s is %d MiB, and a module is %d MiB at most", m.Entry, st.Size()>>20, MaxModule>>20)
	}
	b, err := os.ReadFile(m.EntryPath())
	if err != nil {
		return nil, nil, fmt.Errorf("the entry %s: %w", m.Entry, err)
	}
	return b, st, nil
}

// StatEntry is the entry file as it is now.
func (m *Manifest) StatEntry() (fs.FileInfo, error) {
	st, err := os.Stat(m.EntryPath()) //nolint:gosec // the entry was held to a path inside the plugin's folder (checkEntry)
	if err != nil {
		return nil, fmt.Errorf("the entry %s: %w", m.Entry, err)
	}
	return st, nil
}

// EntryPath is the entry's absolute path.
func (m *Manifest) EntryPath() string { return filepath.Join(m.Dir, filepath.FromSlash(m.Entry)) }

// checkEntryFile holds the entry to a regular file that, with its links
// followed, is still inside the folder: a manifest cannot name /bin/sh
// through a link.
func (m *Manifest) checkEntryFile() error {
	path := m.EntryPath()
	st, err := os.Stat(path) //nolint:gosec // the entry was held to a path inside the plugin's folder (checkEntry), and its links are followed below
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if m.Runtime == Exec {
			return fmt.Errorf("the entry %s is not there yet (a program has to be built first)", m.Entry)
		}
		return fmt.Errorf("the entry %s is not there", m.Entry)
	case err != nil:
		return fmt.Errorf("the entry %s: %w", m.Entry, err)
	case !st.Mode().IsRegular():
		return fmt.Errorf("the entry %s is not a file", m.Entry)
	}
	root, err := filepath.EvalSymlinks(m.Dir)
	if err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("the entry %s: %w", m.Entry, err)
	}
	if rel, err := filepath.Rel(root, real); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("the entry %s is a link to a file outside the plugin's folder", m.Entry)
	}
	if m.Runtime == Exec && st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("the entry %s is not executable (chmod +x)", m.Entry)
	}
	return nil
}

// Entry is one installed plugin as it is listed.
type Entry struct {
	Name string
	Dir  string
	// Manifest is the plugin, ready to start; nil when Err is set.
	Manifest *Manifest
	// Err is why the plugin cannot be used.
	Err error
	// Build is the sha256 of its entry as listed, in hex ("" when it
	// cannot be read): what Settings records when the plugin is switched
	// on, and compares after.
	Build string
}

// List returns the plugins in dir, by name: every folder in it but the
// ones starting with "." or "_". A folder that cannot be used is listed
// with its error. dir may be "" or missing.
func List(dir string) []Entry {
	if dir == "" {
		return nil
	}
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Entry
	for _, de := range des {
		n := de.Name()
		if strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") {
			continue
		}
		sub := filepath.Join(dir, n)
		if st, err := os.Stat(sub); err != nil || !st.IsDir() {
			continue
		}
		e := Entry{Name: n, Dir: sub}
		if !ValidName(n) {
			e.Err = errors.New("a plugin folder's name is lower-case letters, digits, - and _ (32 at most)")
		} else {
			e.Manifest, e.Err = Load(sub)
			if e.Err == nil {
				e.Build, _ = e.Manifest.EntryBuild()
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
