package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"

	"staticbench/internal/config"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
	"staticbench/internal/usererr"
	"staticbench/internal/worker"
)

// `staticbench doctor`: what a new install needs, one line each, and for
// a line that is not right, how to fix it. It reads and asks; it writes
// nothing (the home is not made) and opens no sample.

// The states of a doctor line. Optional is something staticbench runs
// without (FLOSS, a keyboard protocol): said, never a failure.
const (
	docOK       = "ok"
	docWarn     = "warning"
	docFail     = "failed"
	docOptional = "optional"
)

var docMarks = map[string]string{docOK: "✓", docWarn: "!", docFail: "✗", docOptional: "–"}

// docLine is one check.
type docLine struct {
	Name  string `json:"name"`
	State string `json:"state"`
	Says  string `json:"says"`
	Fix   string `json:"fix,omitempty"`
}

// docEnv is what the checks read, so a test can give them a machine.
type docEnv struct {
	build    buildInfo
	modules  func() (string, error)                   // how module outputs are read, as an open has them
	git      func() (path, version string, err error) // rulesets.GitVersion
	floss    func(bin string, template bool) adapters.FLOSSProbe
	sandbox  func() (string, bool)
	home     func() (string, error)
	ui       func(config.Paths) (config.UI, error)
	upgrade  func(index string) (from, to int, ok bool)
	terminal func() docTerminal
}

// docTerminal is what the terminal says of itself.
type docTerminal struct {
	TTY     bool
	Colour  string // "truecolor", "256 colours", "16 colours", "no colour"
	True    bool
	Term    string // $TERM_PROGRAM or $TERM
	Asked   bool   // the terminal answered the keyboard question at all
	Enhance bool   // it disambiguates keys (the kitty keyboard protocol)
}

func realDocEnv(ctx context.Context) docEnv {
	return docEnv{
		build: currentBuild(),
		modules: func() (string, error) {
			mo, err := yarax.New()
			if err != nil {
				return "", err
			}
			name := mo.Name()
			if c, ok := mo.(interface{ Close() error }); ok {
				_ = c.Close()
			}
			return name, nil
		},
		git: func() (string, string, error) {
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			return rulesets.GitVersion(c)
		},
		floss:   func(bin string, template bool) adapters.FLOSSProbe { return adapters.ProbeFLOSS(ctx, bin, template) },
		sandbox: worker.Sandbox,
		home:    config.Home,
		ui:      func(p config.Paths) (config.UI, error) { return config.ReadUI(p.UIPath()) },
		upgrade: func(path string) (int, int, bool) {
			from, to, _, ok := index.PendingUpgrade(ctx, path)
			return from, to, ok
		},
		terminal: askTerminal,
	}
}

// doctor runs every check, in the order a new install meets them.
func doctor(e docEnv) []docLine {
	var out []docLine
	add := func(name, state, says, fix string) {
		out = append(out, docLine{Name: name, State: state, Says: says, Fix: fix})
	}

	// The build.
	b := e.build
	rev := b.Revision
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if rev == "" {
		rev = "unknown revision"
	}
	if b.Modified {
		rev += " (modified)"
	}
	add("build", docOK, fmt.Sprintf("%s, %s, %s/%s, index schema %d", rev, b.GoVersion, runtime.GOOS, runtime.GOARCH, b.Schema), "")

	// YARA-X: the library is linked in, so rules always scan. The module
	// outputs (pe, elf, macho… as features) come from the patched C API
	// or, in a stock build, from a yr of the same version.
	how, err := e.modules()
	switch {
	case err == nil && b.Fork:
		add("YARA-X", docOK, fmt.Sprintf("%s with staticbench's C API patch, linked in: module features by one C call per scan", b.YaraX), "")
	case err == nil:
		add("YARA-X", docWarn, fmt.Sprintf("%s, stock: module features by a yr process per file (%s, %s), which is slower", b.YaraX, how, b.YrDump),
			"make bootstrap && make install builds the patched library in")
	case b.Fork:
		add("YARA-X", docFail, fmt.Sprintf("%s with the C API patch, but module features do not load: %s", b.YaraX, usererr.Text(err)),
			"build again: make bootstrap && make install")
	default:
		add("YARA-X", docFail, fmt.Sprintf("%s, stock, and no usable yr: rules scan, but features come from the native parsers only (%s)", b.YaraX, usererr.Text(err)),
			"make bootstrap && make install builds the patched library in, which needs no yr; or put yr "+b.YaraX+" on PATH")
	}

	// git: the rule set is a repository.
	switch p, v, err := e.git(); {
	case p == "":
		add("git", docFail, "not on PATH: rules are saved and published in a git repository (rulesets/prod)", gitFix())
	case err != nil:
		add("git", docFail, fmt.Sprintf("%s does not run: %v", p, err), gitFix())
	default:
		add("git", docOK, fmt.Sprintf("%s (%s)", p, v), "")
	}

	// The home: where it is, and whether it can be made or written.
	var paths config.Paths
	var ui config.UI
	home, err := e.home()
	switch {
	case err != nil:
		add("home", docFail, err.Error(), "set "+config.EnvHome+" to an absolute path of a folder you own")
	default:
		paths = config.PathsFor(home)
		st, serr := os.Stat(home)
		switch {
		case serr == nil && !st.IsDir():
			add("home", docFail, home+" is a file, not a folder", "move it away, or set "+config.EnvHome+" to another folder")
		case serr == nil:
			if werr := writable(home); werr != nil {
				add("home", docFail, fmt.Sprintf("%s cannot be written: %v", home, werr), "chmod u+rwx "+home+", or set "+config.EnvHome+" to a folder you own")
				break
			}
			says := home
			if m, wide := paths.WideMode(); wide {
				add("home", docWarn, fmt.Sprintf("%s is open to other users (mode %04o): it holds malware and your rules", home, m), "chmod 700 "+home)
				break
			}
			if from, to, ok := e.upgrade(paths.Index); ok {
				says += fmt.Sprintf(" (its index is schema %d: the next start upgrades it to %d, after a backup)", from, to)
			}
			add("home", docOK, says, "")
		case !errors.Is(serr, fs.ErrNotExist):
			// There, perhaps, and not to be looked at: a folder above it
			// that cannot be searched.
			add("home", docFail, fmt.Sprintf("%s cannot be looked at: %v", home, serr), "make the folders above it yours to read, or set "+config.EnvHome+" to a folder you own")
		default:
			// Not there yet: the first start makes it, in the nearest
			// folder that exists.
			parent := home
			for {
				parent = filepath.Dir(parent)
				if _, err := os.Stat(parent); err == nil || parent == filepath.Dir(parent) {
					break
				}
			}
			if werr := writable(parent); werr != nil {
				add("home", docFail, fmt.Sprintf("%s is not there and cannot be made: %s cannot be written (%v)", home, parent, werr),
					"set "+config.EnvHome+" to a folder you own")
			} else {
				add("home", docOK, home+" (not there yet: the first start makes it)", "")
			}
		}
		if u, uerr := e.ui(paths); uerr != nil {
			add("settings", docWarn, fmt.Sprintf("%s does not read, so the defaults are in use: %v", paths.UIPath(), uerr), "fix the line it names, or move the file away: Settings writes a new one")
		} else {
			ui = u
		}
	}

	// FLOSS: optional. floss on PATH, and each install Settings names.
	if !ui.FLOSS.PathOff {
		p := e.floss("floss", false)
		switch {
		case p.Path == "":
			add("FLOSS", docOptional, "not installed (optional): the static strings are read without it; the stack, tight and decoded strings it builds are not",
				"pip install flare-floss (or pipx install flare-floss), or name an install in Settings → FLOSS")
		case p.Missing != "":
			add("FLOSS", docWarn, fmt.Sprintf("%s cannot be used: %s", p.Path, p.Missing), "pip install -U flare-floss, or name another install in Settings → FLOSS")
		default:
			add("FLOSS", docOK, fmt.Sprintf("%s (%s)", p.Path, p.Version), "")
		}
	}
	for _, in := range ui.FLOSS.Installs {
		if in.Off {
			continue
		}
		name := "FLOSS " + in.Name
		if p := e.floss(in.Path, len(in.Args) > 0); p.Missing != "" {
			add(name, docWarn, fmt.Sprintf("%s cannot be used: %s", in.Path, p.Missing), "Settings → FLOSS: fix its path, or switch it off")
		} else {
			add(name, docOK, fmt.Sprintf("%s (%s)", p.Path, p.Version), "")
		}
	}

	// The scan worker's sandbox.
	if how, ok := e.sandbox(); ok {
		add("sandbox", docOK, "corpus scans run in a child under "+how, "")
	} else {
		add("sandbox", docWarn, "corpus scans run in a child with no sandbox: "+how, "")
	}

	// The terminal.
	t := e.terminal()
	switch {
	case !t.TTY:
		add("terminal", docOptional, "not asked: this is not a terminal (run staticbench doctor in the terminal you will use)", "")
	default:
		if t.True {
			add("colour", docOK, fmt.Sprintf("%s (%s)", t.Colour, t.Term), "")
		} else {
			add("colour", docWarn, fmt.Sprintf("%s (%s): the themes are drawn in the nearest colours it has", t.Colour, t.Term),
				"use a terminal with 24-bit colour (iTerm2, Ghostty, kitty, WezTerm), or set COLORTERM=truecolor if yours has it and does not say so")
		}
		switch {
		case t.Enhance:
			add("keyboard", docOK, "the terminal tells keys apart (the kitty keyboard protocol): every key is offered", "")
		case t.Asked:
			add("keyboard", docOptional, "the terminal does not tell ctrl+i from tab (no kitty keyboard protocol): ctrl+i is not offered, and every action has another key, the menus and the palette", "")
		default:
			add("keyboard", docOptional, "the terminal did not answer the question: staticbench asks again when it starts", "")
		}
	}
	return out
}

func gitFix() string {
	if runtime.GOOS == "darwin" {
		return "xcode-select --install (or brew install git)"
	}
	return "install git with your package manager"
}

// writable reports whether a file can be made in dir, by making one and
// removing it.
func writable(dir string) error {
	f, err := os.CreateTemp(dir, ".staticbench-doctor-*")
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return pe.Err
		}
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

// askTerminal reads the colours the terminal has from its environment,
// as the app does, and asks it whether it tells keys apart: the kitty
// keyboard protocol's query, then the device attributes every terminal
// answers, so one that does not know the first is not waited for.
func askTerminal() docTerminal {
	t := docTerminal{Term: os.Getenv("TERM_PROGRAM")}
	if t.Term == "" {
		t.Term = os.Getenv("TERM")
	}
	in, out := os.Stdin.Fd(), os.Stdout.Fd()
	if !term.IsTerminal(in) || !term.IsTerminal(out) {
		return t
	}
	t.TTY = true
	switch colorprofile.Detect(os.Stdout, os.Environ()) {
	case colorprofile.TrueColor:
		t.Colour, t.True = "24-bit colour", true
	case colorprofile.ANSI256:
		t.Colour = "256 colours"
	case colorprofile.ANSI:
		t.Colour = "16 colours"
	default:
		t.Colour = "no colour"
	}
	old, err := term.MakeRaw(in)
	if err != nil {
		return t
	}
	defer func() { _ = term.Restore(in, old) }()
	if _, err := os.Stdout.WriteString("\x1b[?u\x1b[c"); err != nil {
		return t
	}
	reply := make(chan string, 1)
	go func() {
		var got []byte
		buf := make([]byte, 64)
		for {
			n, err := os.Stdin.Read(buf)
			got = append(got, buf[:n]...)
			// The device attributes end the answer: ESC [ ? … c.
			if err != nil || kbdDone(string(got)) {
				reply <- string(got)
				return
			}
		}
	}()
	select {
	case r := <-reply:
		t.Asked, t.Enhance = kbdAnswer(r)
	case <-time.After(time.Second):
	}
	return t
}

// kbdDone reports whether r holds the device attributes' answer.
func kbdDone(r string) bool {
	i := strings.LastIndex(r, "\x1b[?")
	return i >= 0 && strings.HasSuffix(r, "c") && !strings.ContainsAny(r[i+3:len(r)-1], "u\x1b")
}

// kbdAnswer reads the terminal's answer: asked when it answered at all,
// enhanced when the answer has the keyboard protocol's flags (ESC [ ? n u).
func kbdAnswer(r string) (asked, enhanced bool) {
	if !strings.Contains(r, "\x1b[?") {
		return false, false
	}
	for _, part := range strings.Split(r, "\x1b[?")[1:] {
		if i := strings.IndexAny(part, "uc"); i >= 0 && part[i] == 'u' {
			return true, true
		}
	}
	return true, false
}

// errDoctor is a doctor with a failed line: exit status 1, nothing more
// to say.
var errDoctor = errors.New("a check failed")

func newDoctorCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "doctor",
		Short: "Check this install: the build, YARA-X, git, the home, FLOSS, the sandbox and the terminal",
		Long: `doctor checks what staticbench needs and says how to fix what is not right:

  build      which build this is
  YARA-X     the library linked in, and how module features are read
  git        rules are saved and published in a git repository
  home       ~/.staticbench (or $STATICBENCH_HOME): there, yours, writable
  FLOSS      optional: the strings a program builds as it runs
  sandbox    what confines the child that scans corpus files
  colour     whether the terminal has 24-bit colour
  keyboard   whether the terminal tells keys apart (ctrl+i from tab)

✓ is right, ! works but could be better, ✗ has to be fixed, – is optional
and not there. It exits 1 when a line is ✗. It writes nothing and opens no
sample; run it in the terminal you will use, since it asks the terminal.`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lines := doctor(realDocEnv(cmd.Context()))
			if asJSON {
				if err := writeJSON(cmd.OutOrStdout(), lines); err != nil {
					return err
				}
			} else {
				printDoctor(cmd.OutOrStdout(), lines)
			}
			for _, l := range lines {
				if l.State == docFail {
					return errDoctor
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}

func printDoctor(w io.Writer, lines []docLine) {
	failed, warned := 0, 0
	for _, l := range lines {
		fmt.Fprintf(w, "%s %-9s %s\n", docMarks[l.State], l.Name, l.Says)
		if l.Fix != "" {
			fmt.Fprintf(w, "  %-9s fix: %s\n", "", l.Fix)
		}
		switch l.State {
		case docFail:
			failed++
		case docWarn:
			warned++
		}
	}
	switch {
	case failed > 0:
		fmt.Fprintf(w, "\n%d to fix before staticbench is of use.\n", failed)
	case warned > 0:
		fmt.Fprintf(w, "\nstaticbench runs. %d could be better.\n", warned)
	default:
		fmt.Fprintln(w, "\nstaticbench is ready: staticbench open <file> opens one.")
	}
}
