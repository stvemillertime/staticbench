package tui

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/engine/adapters"
	"staticbench/internal/jump"
	"staticbench/internal/theme"
	"staticbench/testdata/gen"
)

// The terminal-escape test. Every
// field a sample controls is given text that a terminal would act on:
// ESC and CSI, OSC 8 (a link) and OSC 52 (the clipboard), BEL, the C1
// controls as UTF-8 (U+009B is an 8-bit CSI, U+009D an 8-bit OSC), a lone
// 0x9b byte, and the bidi overrides. The sample is opened with the real
// engines, every Analysis view and every page is drawn, and the frame,
// the window title and the clipboard must carry none of it raw.

// hostile is what each sample-controlled field is given (or as much of it
// as the field holds).
var hostile = []string{
	"\x1b[2J",                            // CSI: clear the screen
	"\x1b[38;5;201m",                     // CSI: a colour the mono theme never draws
	"\x1b]8;;http://evil.example/\x1b\\", // OSC 8: a link
	"\x1b]52;c;ZXZpbA==\x07",             // OSC 52: write the clipboard
	"\x07",                               // BEL
	"\u009b2J",                           // C1 CSI, as UTF-8
	"\u009d52;c;ZXZpbA==\u009c",          // C1 OSC … ST, as UTF-8
	"\x9b",                               // a lone 8-bit CSI byte
	"\u202eexe.txt\u202c",                // bidi override, then pop
	"\u2066\u2067\u2068\u2069",           // bidi isolates
	"\u200f\u061c",                       // RLM, ALM
	// 33 parameters: x/ansi's parser (the compositor's) indexes past its
	// 32 and panics.
	"\x1b[" + strings.Repeat("1;", 33) + "m",
	"\x9b" + strings.Repeat(":", 33) + "0",
}

func hostileText(tag string) string { return tag + strings.Join(hostile, tag) + tag }

// badRune is a rune that must not reach the terminal raw.
func badRune(r rune) bool {
	switch {
	case r < 0x20 && r != '\n':
		return true
	case r == 0x7f, r >= 0x80 && r <= 0x9f:
		return true
	case r == 0x200e || r == 0x200f || r == 0x061c:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// frameProblems lists what in frame would reach the terminal as control:
// any escape sequence but SGR, SGR in a colour the theme never draws
// (the sample's own), and any bad rune in the text.
func frameProblems(frame string) []string {
	var out []string
	state := byte(0)
	b := []byte(frame)
	for len(b) > 0 {
		seq, width, n, ns := ansi.DecodeSequence(b, state, nil)
		state = ns
		switch {
		case len(seq) > 0 && seq[0] >= 0x80 && seq[0] <= 0x9f:
			out = append(out, fmt.Sprintf("byte %#x", seq[0]))
		case width == 0 && len(seq) > 0 && seq[0] == 0x1b:
			s := string(seq)
			switch {
			case !ansi.HasCsiPrefix(seq) || !strings.HasSuffix(s, "m"):
				out = append(out, fmt.Sprintf("escape %q", s))
			case strings.Count(s, ";")+strings.Count(s, ":") >= 32:
				out = append(out, fmt.Sprintf("an SGR of over 32 parameters %q", s))
			case strings.Contains(s, "38;5;201"):
				out = append(out, fmt.Sprintf("the sample's own SGR %q", s))
			}
		default:
			for _, r := range string(seq) {
				if r == utf8.RuneError && len(seq) == 1 && seq[0] >= 0x80 {
					out = append(out, fmt.Sprintf("byte %#x", seq[0]))
				} else if badRune(r) {
					out = append(out, fmt.Sprintf("rune %U", r))
				}
			}
		}
		b = b[n:]
	}
	return out
}

func TestFrameProblemsCatches(t *testing.T) {
	for _, h := range hostile {
		if len(frameProblems("a"+h+"b")) == 0 {
			t.Errorf("%q is not caught", h)
		}
	}
	if got := frameProblems("\x1b[1mbold\x1b[m plain\n→ ·"); len(got) != 0 {
		t.Errorf("false positives: %q", got)
	}
}

type hostileSample struct {
	name string
	data []byte
}

func hostileSamples() []hostileSample {
	h := hostileText("Z")
	short := "\x1b]52;c\x07" // 8 bytes: a PE section name
	blob := []byte("\x00\x00" + h + "\x00\x00" + "plain " + h + " text\x00")
	pe := gen.PE(gen.PE64, gen.DLL, gen.Seed(11),
		gen.Section(short, blob),
		gen.Section("\u009b2J\u202e", blob),
		gen.Imports("k"+h+".dll", "Get"+h+"Proc"),
		gen.Exports("e"+h+".dll", "Ex"+h+"port"),
		gen.Resource(10, 7, 0x409, []byte(h)))
	elf := gen.ELF(gen.ELF64, gen.Symbols("sym"+h), gen.Needed("lib"+h+".so"), gen.Interp("/lib/ld"+h))
	zip := gen.Zip("", gen.ZipMember{Name: "m" + h + ".txt", Data: []byte(h)}, gen.ZipMember{Name: "n" + h, Data: []byte("x"), Store: true})
	ole := gen.OLE([16]byte{1}, gen.OLEStream{Path: "S" + "\u202e\u009b", Data: []byte(h)},
		gen.OLEStream{Path: "\x05SummaryInformation", Data: gen.SummaryInfo(gen.OLEProp{ID: 2, Text: "T" + h}, gen.OLEProp{ID: 4, Text: "A" + h})})
	pdf := []byte("%PDF-1.4\n1 0 obj\n<< /Title (T" + h + ") /Author (A" + h + ") /Producer (P" + h + ") >>\nendobj\n" +
		"2 0 obj\n<< /Type /Catalog /URI (http://x/" + h + ") >>\nendobj\ntrailer\n<< /Root 2 0 R /Info 1 0 R >>\n%%EOF\n")
	return []hostileSample{{"pe", pe}, {"elf", elf}, {"zip", zip}, {"ole", ole}, {"pdf", pdf}}
}

// hostileRule matches every hostile sample and carries the payload in its
// metadata, as a rule set from someone else could.
func hostileRule() string {
	// A YARA-X string escapes its C0 controls and a byte that is not
	// UTF-8 (\x1b, \x9b); its other runes are written as they are. (A
	// byte replacer would split U+009B's encoding, C2 9B, and the rule
	// would not compile: it did not, before the fix.)
	var b strings.Builder
	h0 := hostileText("Z")
	for i := 0; i < len(h0); {
		r, n := utf8.DecodeRuneInString(h0[i:])
		switch {
		case r == utf8.RuneError && n == 1, r < 0x20:
			fmt.Fprintf(&b, `\x%02x`, h0[i])
		case r == '"' || r == '\\':
			b.WriteString(`\` + string(r))
		default:
			b.WriteString(h0[i : i+n])
		}
		i += n
	}
	h := b.String()
	return `rule SB_Hostile { meta: description = "d` + h + `" author = "a` + h + `" strings: $z = "Z" condition: $z }`
}

func TestRVSEC002TerminalEscapes(t *testing.T) {
	hostileWalk(t, func(t *testing.T, a *App, where string, seen map[string]bool) {
		t.Helper()
		for _, p := range frameProblems(a.Render()) {
			if k := where + ": " + p; !seen[k] {
				seen[k] = true
				t.Error(k)
			}
		}
		if v := a.View(); strings.ContainsFunc(v.WindowTitle, badRune) {
			if k := "title " + fmt.Sprintf("%q", v.WindowTitle); !seen[k] {
				seen[k] = true
				t.Error(k)
			}
		}
	})
}

// TestRVSEC006ViewsEscapeThemselves: Clean
// keeps a sample's controls off the terminal by dropping them, so the
// analyst never sees that a name held ESC or U+202E. Each view should
// write them as visible escapes itself (termsafe.Line), as the Evidence
// list and Structure do, and leave Clean nothing to change.
func TestRVSEC006ViewsEscapeThemselves(t *testing.T) {
	hostileWalk(t, func(t *testing.T, a *App, where string, seen map[string]bool) {
		t.Helper()
		cleaned = func(id, _ string) {
			if k := where + ": " + id; !seen[k] {
				seen[k] = true
				t.Errorf("%s: Clean had to change layer %s", where, id)
			}
		}
		defer func() { cleaned = nil }()
		a.Render()
	})
}

// hostileWalk opens each hostile sample, under a hostile file name, with
// the real engines and the hostile rule, and calls check on the first
// frame, every Analysis view with its first rows, and every page.
func hostileWalk(t *testing.T, check func(t *testing.T, a *App, where string, seen map[string]bool)) {
	t.Helper()
	eng := testEngines(t, hostileRule())
	for _, smp := range hostileSamples() {
		t.Run(smp.name, func(t *testing.T) {
			// The file's own name is the sample's too. APFS takes any
			// UTF-8 in a name, so only the lone byte is left out.
			p := filepath.Join(t.TempDir(), smp.name+strings.ToValidUTF8(strings.ReplaceAll(hostileText("N"), "/", "_"), ""))
			if err := os.WriteFile(p, smp.data, 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng, Settings: hostileSettings(t)})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			ch := make(chan tea.Msg, 4096)
			s.Bus.Attach(chanSender(ch))
			a := s.App
			a.Update(tea.WindowSizeMsg{Width: 200, Height: 60})
			st := a.Evidence()
			pump(t, a, ch, func() bool {
				for _, slot := range []string{adapters.SlotYara, adapters.SlotFeatures} {
					if es, ok := st.Status(slot); !ok || !es.Done {
						return false
					}
				}
				return true
			})
			seen := map[string]bool{}
			check(t, a, "open", seen)
			for i := 0; i < a.Panel(PanelCenter).Base; i++ {
				a.Run("view.select", Args{Panel: PanelCenter, View: i + 1})
				name := a.Panel(PanelCenter).view().Name()
				check(t, a, name, seen)
				// Down the first rows, so the Inspector shows each.
				for range 12 {
					press(a, "j")
					check(t, a, name+" row", seen)
				}
			}
			// Each piece of evidence whose text is hostile: selected (the
			// Inspector, the breadcrumbs, Xrefs show it) and put in the
			// cart, so the Cart and the Wizard draw it too.
			n := 0
			for _, e := range st.All() {
				if !strings.ContainsFunc(e.Value, badRune) || n >= 6 {
					continue
				}
				n++
				a.jumpEvidence(e.Key)
				check(t, a, "selected "+e.Kind.String(), seen)
				press(a, "c")
				press(a, "g", "x")
				check(t, a, "xrefs of "+e.Kind.String(), seen)
				press(a, "g", "a")
			}
			for _, k := range []string{"u", "C", "W", "L", ","} { // u: the Status page has the file's name
				press(a, k)
				check(t, a, a.Panel(PanelCenter).view().Name(), seen)
				press(a, "g", "a")
			}
			// The Queue: the hostile file's folder, its name
			// a row, with the real engines.
			drain(a, a.Run("queue.folder", Args{Text: filepath.Dir(p)}))
			pump(t, a, ch, func() bool { return a.fq.run == nil })
			if _, rows, _ := a.Queue(); len(rows) != 1 {
				t.Fatalf("the queue has %d rows", len(rows))
			}
			check(t, a, "Queue", seen)
			press(a, "s")
			check(t, a, "Queue sorted", seen)
			press(a, "g", "a")
			// The jump prompt: every kind's rows, the names
			// the sample's.
			press(a, "ctrl+k")
			a.Update(a.jumpBuild(a.sampleTab, a.jumpSource())())
			press(a, "z")
			if a.jump == nil || a.jump.ix == nil || a.jump.f.Total == 0 {
				t.Fatal("the jump prompt has no rows")
			}
			for range int(jump.NumKinds) + 1 {
				check(t, a, fmt.Sprintf("jump %s", a.jump.kind), seen)
				press(a, "tab")
			}
			press(a, "esc")
			// The Agent page, a view plugin's tab,
			// prevalence, the rule profile, hovers and error sentences.
			hostileSurfaces(t, a, ch, seen, check)
		})
	}
}

// TestRVSEC003ClipboardSanitized: what is copied carries no control raw.
// A sample's string with ESC [ 201 ~ in it ends a shell's bracketed paste
// when it is pasted, and what follows it runs as typed.
func TestRVSEC003ClipboardSanitized(t *testing.T) {
	var native []string
	was := nativeCopy
	nativeCopy = func(s string) tea.Cmd { native = append(native, s); return nil }
	defer func() { nativeCopy = was }()
	a := newApp(t, 120, 40)
	payload := "echo hi\x1b[201~\nrm -rf ~\n" + hostileText("Z")
	cmd := a.clip(payload)
	var osc []string
	var walk func(tea.Msg)
	walk = func(m tea.Msg) {
		switch m := m.(type) {
		case tea.BatchMsg:
			for _, c := range m {
				if c != nil {
					walk(c())
				}
			}
		case nil:
		default:
			osc = append(osc, fmt.Sprint(m))
		}
	}
	if cmd != nil {
		walk(cmd())
	}
	if len(native) != 1 {
		t.Fatalf("the system clipboard got %d copies", len(native))
	}
	for _, got := range append(native, osc...) {
		for _, r := range got {
			if badRune(r) && r != '\t' {
				t.Errorf("copied %U raw in %q", r, got)
				break
			}
		}
	}
}

// TestCleanKeepsTheThemes: Clean drops nothing the App draws itself. Every
// built-in theme draws every view and page of the fixture, with the
// palette, a menu and the key sheet open, and no layer is changed.
func TestCleanKeepsTheThemes(t *testing.T) {
	var got []string
	cleaned = func(id, before string) {
		for _, p := range frameProblems(before) {
			got = append(got, id+": "+p)
		}
		if len(got) == 0 {
			got = append(got, id+": changed")
		}
	}
	defer func() { cleaned = nil }()
	for _, name := range theme.Names() {
		th, err := theme.Builtin(name)
		if err != nil {
			t.Fatal(err)
		}
		a := newEvidenceApp(t, fixtureSample(), 160, 48, nil)
		a.theme, a.tk = th, theme.Resolve(th)
		a.Render()
		for i := 0; i < a.Panel(PanelCenter).Base; i++ {
			a.Run("view.select", Args{Panel: PanelCenter, View: i + 1})
			press(a, "j", "j")
		}
		for _, k := range []string{"C", "W", "L", ",", "g a"} {
			press(a, strings.Fields(k)...)
		}
		press(a, ":")
		press(a, "esc")
		press(a, "?")
		press(a, "esc")
		click(a, 80, 20)
		a.Update(tea.MouseClickMsg{X: 80, Y: 20, Button: tea.MouseRight})
		a.Render()
		press(a, "esc")
		for _, g := range got {
			t.Errorf("%s: %s", name, g)
		}
		got = got[:0]
	}
}

// TestRVSEC006EscapesExplained: every escape a view draws for a sample's
// hidden character is explained where it is drawn (hover and F1): the
// character's name and what its kind does.
func TestRVSEC006EscapesExplained(t *testing.T) {
	for line, want := range map[string]string{
		`x.exe\u202eexe.txt`: "U+202E RLO (right-to-left override)",
		`a\x1b[2Jb`:          "U+001B ESC (escape)",
		`bell\x07`:           "U+0007 BEL (bell)",
		`c1 \u009b2J`:        "U+009B CSI (8-bit control sequence introducer)",
		`lone\x9b`:           "byte 0x9B (not UTF-8)",
		`iso\u2066\u2069`:    "U+2066 LRI (left-to-right isolate)",
		`zw\u200bspace`:      "U+200B ZWSP (zero-width space)",
		`two\nlines`:         "newline",
	} {
		rs := []rune(line)
		x := strings.IndexRune(line, '\\')
		x = utf8.RuneCountInString(line[:x]) + 1 // inside the escape
		title, text, ok := lookupTermIn(nil, []string{"Structures"}, rs, x)
		if !ok || !strings.Contains(title, want) || text == "" {
			t.Errorf("%q at %d: %q %q %v", line, x, title, text, ok)
		}
	}
	// Text that holds no escape is not explained as one.
	if title, _, ok := hiddenAt([]rune(`C:\Windows\explorer.exe`), 3); ok {
		t.Errorf("a path is explained as a hidden character: %q", title)
	}
}

// TestC17HiddenCharactersAreEvidence is card C-17: each R4 escape fixture
// in a hostile sample (its name, its sections, imports and exports, its
// strings) is one row of evidence, feature:sb.hidden.char=<kind>, drawn
// in the Evidence panel with its escape in the Hidden role.
func TestC17HiddenCharactersAreEvidence(t *testing.T) {
	eng := testEngines(t, hostileRule())
	smp := hostileSamples()[0] // the PE
	p := filepath.Join(t.TempDir(), "x.exe"+"\u202e"+"exe.txt")
	if err := os.WriteFile(p, smp.data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSample(context.Background(), p, Options{Theme: theme.MonoTheme(), Engines: eng})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ch := make(chan tea.Msg, 4096)
	s.Bus.Attach(chanSender(ch))
	a := s.App
	a.Update(tea.WindowSizeMsg{Width: 200, Height: 120})
	pump(t, a, ch, a.Settled)
	st := a.Evidence()
	rows := map[string]bool{}
	for _, e := range st.All() {
		if v, ok := strings.CutPrefix(e.Key, "feature:sb.hidden.char="); ok {
			if rows[v] {
				t.Errorf("two rows for %s", v)
			}
			rows[v] = true
		}
	}
	// One row for each kind the fixtures hold: ESC (the CSIs, the SGR,
	// OSC 8 and OSC 52), BEL, the C1 CSI, OSC and ST, the lone 0x9b, the
	// override and its pop, the isolates, RLM and ALM.
	for _, k := range []string{"U+0007", "U+001B", "U+009B", "U+009C", "U+009D", "0x9B",
		"U+202C", "U+202E", "U+2066", "U+2067", "U+2068", "U+2069", "U+200F", "U+061C"} {
		if !rows[k] {
			t.Errorf("no sb.hidden.char row for %s (rows %v)", k, rows)
		}
	}
	e, ok := st.Key("feature:sb.hidden.char=U+202E")
	if !ok || !strings.HasPrefix(e.Meta["in"], "the file name") || e.Meta["reads_as"] != "x.exetxt.exe" {
		t.Errorf("U+202E: %v %+v", ok, e)
	}
	a.jumpEvidence("feature:sb.hidden.char=U+202E")
	frame := strings.Join(plain(a), "\n")
	if !strings.Contains(frame, "› sb.hidden.char=U+202E ›") {
		t.Errorf("the breadcrumbs do not name the row:\n%s", frame)
	}
	if !strings.Contains(frame, "escape="+`\u202e`) || !strings.Contains(frame, "reads_as=x.exetxt.exe") {
		t.Errorf("the Inspector does not show the row's escape and what the name reads as:\n%s", frame)
	}
}
