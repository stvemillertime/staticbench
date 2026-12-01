// Package assist checks what the agent drafted.
// It is the llm.Verifier the TUI
// and `staticbench llm ask` give the agent:
//
//   - a drafted rule is compiled against the prelude (as the drafts set
//     compiles it) and, when it compiles, scanned over the targets: the
//     current buffer and the other open samples;
//   - a proposed recipe is parsed and run in memory over its span, and
//     what it made is described (size, format, entropy, printable share);
//   - a plugin draft is written under plugins/_drafts/<name>/ and nowhere
//     else, and read back: its plugin.toml parsed (nothing is built or
//     run), its Go files parsed for syntax.
//
// A rule that does not compile, a recipe that does not run and a draft
// whose files do not read back are what the agent is sent back once.
// Nothing here starts a program, and nothing is switched on.
package assist

import (
	"context"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"staticbench/internal/deadline"
	"strings"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/derive"
	"staticbench/internal/fsutil"
	"staticbench/internal/llm"
	"staticbench/internal/plugin"
	"staticbench/internal/rulesets"
)

// DraftsDir is the drafts' folder in plugins/: plugin.List skips it, as
// it skips every name starting with "_".
const DraftsDir = "_drafts"

// Target is a buffer a drafted rule is tested on.
type Target struct {
	Name string // what the card calls it: "this sample", a file name
	Data []byte
}

// MaxTargets bounds the buffers a rule is tested on.
const MaxTargets = 16

// scanTimeout bounds one scan of a drafted rule.
const scanTimeout = 10 * time.Second

// Verifier checks an answer's drafts.
type Verifier struct {
	// Prelude is the prelude's text (prod/_global/prelude.yar), which
	// every rule compiles against; "" is the default prelude.
	Prelude string
	// PreludePath is read for the prelude when Prelude is "" (at Verify,
	// off the UI goroutine); a file that cannot be read is the default.
	PreludePath string
	// Targets are what a compiled rule is scanned over, the current
	// buffer first.
	Targets []Target
	// Drafts is plugins/_drafts in the home; "" writes no plugin draft
	// (it is checked, and the card says it was not written).
	Drafts string
}

var _ llm.Verifier = (*Verifier)(nil)

// Verify checks a's drafted rules, proposed recipes and plugin drafts.
func (v *Verifier) Verify(ctx context.Context, smp *llm.Sample, a *llm.Answer) llm.Verification {
	var out llm.Verification
	var fix []string
	for _, r := range a.DraftedRules {
		c, f := v.rule(ctx, r)
		out.Checks = append(out.Checks, c)
		fix = append(fix, f...)
	}
	for i, r := range a.ProposedRecipes {
		c, f := recipe(smp, i, r)
		out.Checks = append(out.Checks, c)
		fix = append(fix, f...)
	}
	for _, p := range a.DraftedPlugins {
		c, f := v.plugin(p)
		out.Checks = append(out.Checks, c)
		fix = append(fix, f...)
	}
	out.Fix = strings.Join(fix, "\n")
	return out
}

func (v *Verifier) prelude() string {
	if strings.TrimSpace(v.Prelude) == "" && v.PreludePath != "" {
		if b, err := os.ReadFile(v.PreludePath); err == nil {
			v.Prelude = string(b)
		}
		v.PreludePath = ""
	}
	if strings.TrimSpace(v.Prelude) == "" {
		return rulesets.DefaultPrelude
	}
	return v.Prelude
}

// rule compiles r against the prelude and scans the targets.
func (v *Verifier) rule(ctx context.Context, r llm.DraftRule) (llm.Check, []string) {
	c := llm.Check{What: "rule " + r.Name}
	chk, err := rulesets.CheckRule(v.prelude(), r.Text)
	if err != nil {
		c.Lines = append(c.Lines, "the YARA-X compiler could not be started: "+err.Error())
		return c, nil
	}
	var fix []string
	for _, d := range chk.Errors {
		where := "the prelude"
		if d.File == rulesets.DraftOrigin {
			where = fmt.Sprintf("line %d", d.Line)
		}
		msg := fmt.Sprintf("does not compile: %s: %s", where, oneLine(cmpOr(d.Title, d.Text)))
		c.Lines = append(c.Lines, msg)
		fix = append(fix, "rule "+r.Name+" "+msg)
	}
	if !chk.OK() {
		return c, fix
	}
	c.OK = true
	c.Lines = append(c.Lines, "compiles against the prelude")
	for _, w := range chk.Warnings {
		if w.File == rulesets.DraftOrigin {
			c.Lines = append(c.Lines, fmt.Sprintf("warning: line %d: %s", w.Line, oneLine(cmpOr(w.Title, w.Text))))
		}
	}
	if len(v.Targets) == 0 {
		c.Lines = append(c.Lines, "not tested: no sample is open")
		return c, nil
	}
	comp, err := rulesets.CompileText(rulesets.DraftsName, v.prelude(), r.Text)
	if err != nil {
		c.Lines = append(c.Lines, "not tested: "+oneLine(err.Error()))
		return c, nil
	}
	pool := rulesets.NewPool(comp.Yara, 1, scanTimeout)
	defer pool.Close() // destroys comp's rules
	for i, t := range v.Targets {
		if i == MaxTargets {
			c.Lines = append(c.Lines, fmt.Sprintf("%d more open buffers not tested", len(v.Targets)-MaxTargets))
			break
		}
		var ms []rulesets.Match
		var serr error
		if gerr := buffer.Guard(func() { ms, serr = pool.ScanMatches(ctx, t.Data) }); gerr != nil {
			serr = gerr
		}
		if serr != nil {
			c.Lines = append(c.Lines, fmt.Sprintf("%s: not scanned: %s", t.Name, oneLine(serr.Error())))
			continue
		}
		hit := slices.IndexFunc(ms, func(m rulesets.Match) bool { return m.Rule == r.Name })
		if hit < 0 {
			c.Lines = append(c.Lines, t.Name+": no match")
			continue
		}
		n := 0
		var ids []string
		for _, p := range ms[hit].Patterns {
			n += len(p.Matches)
			ids = append(ids, p.ID)
		}
		line := t.Name + ": matches"
		if n > 0 {
			line += fmt.Sprintf(" (%d hits of %s)", n, strings.Join(ids, " "))
		}
		c.Lines = append(c.Lines, line)
	}
	return c, nil
}

// recipe runs proposal i over its span of the sample.
func recipe(smp *llm.Sample, i int, r llm.Recipe) (llm.Check, []string) {
	c := llm.Check{What: fmt.Sprintf("recipe %d", i+1)}
	failed := func(msg string) (llm.Check, []string) {
		c.Lines = append(c.Lines, msg)
		return c, []string{fmt.Sprintf("proposed_recipes[%d] (%q): %s", i, r.Steps, msg)}
	}
	if smp == nil || smp.Buf == nil || r.Buffer != smp.Buf.ID.String() {
		c.Lines = append(c.Lines, "not run: it is over another buffer")
		return c, nil
	}
	text := derive.Join(r.Offset, r.Length, r.Steps)
	rc, err := derive.Parse(text)
	if err != nil {
		return failed("does not parse: " + oneLine(err.Error()))
	}
	if rc.SliceOnly() {
		return failed("has no steps after the slice")
	}
	var out *bufferOut
	if gerr := buffer.Guard(func() { out, err = make1(smp, rc) }); gerr != nil {
		err = gerr
	}
	if err != nil {
		return failed("fails: " + oneLine(err.Error()))
	}
	c.OK = true
	c.Lines = append(c.Lines, fmt.Sprintf("makes %d bytes, format %s, entropy %.2f, %.0f%% printable", out.size, cmpOr(out.format, "unknown"), out.entropy, out.printable*100))
	if out.head != "" {
		c.Lines = append(c.Lines, "starts "+out.head)
	}
	return c, nil
}

type bufferOut struct {
	size               int64
	format, head       string
	entropy, printable float64
}

func make1(smp *llm.Sample, rc *derive.Recipe) (*bufferOut, error) {
	ctx, cancel := deadline.Sample(context.Background(), 0)
	defer cancel()
	b, err := derive.Make(ctx, smp.Buf, rc)
	if err != nil {
		return nil, err
	}
	ent, pr := derive.Score(b.Data)
	head := b.Data[:min(len(b.Data), 24)]
	return &bufferOut{size: b.Size, format: b.Format.Format, entropy: ent, printable: pr, head: printableHead(head)}, nil
}

// printableHead is a buffer's first bytes as the card shows them: text
// when they are text, else hex.
func printableHead(b []byte) string {
	text := true
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			text = false
			break
		}
	}
	if text && len(b) > 0 {
		return fmt.Sprintf("%q", b)
	}
	var sb strings.Builder
	for i, c := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02x", c)
	}
	return sb.String()
}

// plugin writes p under Drafts/<name>/ and reads it back.
func (v *Verifier) plugin(p llm.PluginDraft) (llm.Check, []string) {
	c := llm.Check{What: "plugin " + p.Name}
	var fix []string
	problem := func(msg string) {
		c.Lines = append(c.Lines, msg)
		fix = append(fix, "plugin "+p.Name+": "+msg)
	}
	files := map[string]string{}
	for _, f := range p.Files {
		files[f.Path] = f.Content
	}
	m, err := plugin.Parse(p.Name, []byte(files["plugin.toml"]))
	switch {
	case err != nil:
		problem("plugin.toml: " + oneLine(err.Error()))
	case string(m.Kind) != p.Kind:
		problem(fmt.Sprintf("plugin.toml says kind %q, the draft is %q", m.Kind, p.Kind))
	}
	fset := token.NewFileSet()
	for _, f := range p.Files {
		if path.Ext(f.Path) != ".go" {
			continue
		}
		if _, err := parser.ParseFile(fset, f.Path, f.Content, parser.SkipObjectResolution); err != nil {
			problem(oneLine(err.Error()))
		}
	}
	if gm, ok := files["go.mod"]; ok && !strings.HasPrefix(strings.TrimSpace(gm), "module ") {
		problem("go.mod does not start with a module line")
	}
	if m != nil && m.Runtime == plugin.Exec {
		if _, ok := files["main.go"]; !ok {
			problem("an exec plugin has a main.go to build")
		}
	}
	if v.Drafts == "" {
		c.Lines = append(c.Lines, "not written: there is no staticbench home")
	} else {
		dir, err := WriteDraft(v.Drafts, p)
		if err != nil {
			c.Lines = append(c.Lines, "not written: "+oneLine(err.Error()))
		} else {
			c.Dir = dir
			c.Lines = append(c.Lines, fmt.Sprintf("written to %s (%d files); not built, not installed, off", dir, len(p.Files)))
		}
	}
	c.OK = len(fix) == 0 && c.Dir != ""
	if m != nil && m.Runtime == plugin.Exec && c.OK {
		c.Lines = append(c.Lines, fmt.Sprintf("to try it: cd %s && go build -o %s && staticbench plugin check %s/ --run", c.Dir, m.Entry, c.Dir))
	}
	return c, fix
}

// WriteDraft writes p's files as drafts/<name>/, replacing an earlier
// draft of that name (drafts holds only what the agent drafted). Every
// path is held inside the folder (llm.CheckDraftPath, and os.Root). Files
// are 0600 in 0700 folders. It returns the folder.
func WriteDraft(drafts string, p llm.PluginDraft) (string, error) {
	if !plugin.ValidName(p.Name) {
		return "", fmt.Errorf("%q is not a plugin name", p.Name)
	}
	for _, f := range p.Files {
		if err := llm.CheckDraftPath(f.Path); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(drafts, 0o700); err != nil {
		return "", err
	}
	dir := filepath.Join(drafts, p.Name)
	tmp, err := os.MkdirTemp(drafts, "."+p.Name+"-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp) //nolint:errcheck // gone once renamed
	root, err := os.OpenRoot(tmp)
	if err != nil {
		return "", err
	}
	defer root.Close() //nolint:errcheck // read-only use after the writes
	for _, f := range p.Files {
		if d := path.Dir(f.Path); d != "." {
			if err := root.MkdirAll(d, 0o700); err != nil {
				return "", err
			}
		}
		if err := root.WriteFile(f.Path, []byte(f.Content), 0o600); err != nil {
			return "", err
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := fsutil.Move(tmp, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// Draft is a plugin draft on disk.
type Draft struct {
	Name  string
	Dir   string
	Kind  string // from its plugin.toml, "" when it does not read
	Files int
	Err   error // why its plugin.toml does not read
}

// Drafts lists drafts' folders (not the temporary ones being written).
func Drafts(drafts string) []Draft {
	ents, err := os.ReadDir(drafts)
	if err != nil {
		return nil
	}
	var out []Draft
	for _, e := range ents {
		if !e.IsDir() || !plugin.ValidName(e.Name()) {
			continue
		}
		d := Draft{Name: e.Name(), Dir: filepath.Join(drafts, e.Name())}
		_ = filepath.WalkDir(d.Dir, func(_ string, de fs.DirEntry, err error) error {
			if err == nil && de.Type().IsRegular() {
				d.Files++
			}
			return nil
		})
		text, err := os.ReadFile(filepath.Join(d.Dir, plugin.ManifestName))
		if err == nil {
			var m *plugin.Manifest
			if m, err = plugin.Parse(d.Name, text); err == nil {
				d.Kind = string(m.Kind)
			}
		}
		d.Err = err
		out = append(out, d)
	}
	return out
}

// ErrInstalled is a draft whose name an installed plugin has.
var ErrInstalled = errors.New("a plugin of that name is installed already")

// Install moves drafts/<name> to plugins/<name>. It is then listed in
// Settings, off: switching it on, and building it, are the analyst's.
// The caller makes sure ui.toml does not have the name switched on.
func Install(drafts, plugins, name string) (string, error) {
	if !plugin.ValidName(name) {
		return "", fmt.Errorf("%q is not a plugin name", name)
	}
	src := filepath.Join(drafts, name)
	if st, err := os.Stat(src); err != nil || !st.IsDir() {
		return "", fmt.Errorf("there is no draft %s in %s", name, drafts)
	}
	text, err := os.ReadFile(filepath.Join(src, plugin.ManifestName))
	if err != nil {
		return "", fmt.Errorf("the draft has no %s", plugin.ManifestName)
	}
	if _, err := plugin.Parse(name, text); err != nil {
		return "", fmt.Errorf("the draft's %s: %w", plugin.ManifestName, err)
	}
	dst := filepath.Join(plugins, name)
	if _, err := os.Lstat(dst); err == nil {
		return "", fmt.Errorf("%w: %s", ErrInstalled, dst)
	}
	if err := os.MkdirAll(plugins, 0o700); err != nil {
		return "", err
	}
	if err := fsutil.Move(src, dst); err != nil {
		return "", err
	}
	return dst, nil
}

func oneLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
