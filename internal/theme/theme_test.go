package theme

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestBuiltinsValidate(t *testing.T) {
	// Every built-in validates, says what it is, and colours every role
	// (mono: none).
	for _, n := range Names() {
		th, err := Builtin(n)
		if err != nil {
			t.Fatal(err)
		}
		if err := th.Validate(); err != nil {
			t.Error(err)
		}
		if th.Name != n || About(n) == "" {
			t.Errorf("theme %q: name %q, about %q", n, th.Name, About(n))
		}
		tk := Resolve(th)
		for _, r := range Roles() {
			if open, _ := tk.SGR(r); !th.Mono && !strings.HasPrefix(open, "\x1b[") {
				t.Errorf("theme %s role %d: SGR %q", n, r, open)
			}
		}
	}
	if _, err := Builtin("no-such-theme"); err == nil || !strings.Contains(err.Error(), "gruvbox") {
		t.Errorf("unknown theme: %v", err)
	}
	bad := Mocha()
	bad.Evidence.Yara = "yellow"
	if bad.Validate() == nil {
		t.Error("non-hex colour accepted")
	}
}

func TestMochaRolesAreColoured(t *testing.T) {
	tk := Resolve(Mocha())
	for _, r := range Roles() {
		open, closeSeq := tk.SGR(r)
		if !strings.HasPrefix(open, "\x1b[") || closeSeq == "" {
			t.Errorf("role %d: SGR %q %q", r, open, closeSeq)
		}
		if got := tk.Render(r, "abc"); got != open+"abc"+closeSeq {
			t.Errorf("role %d: Render %q", r, got)
		}
	}
	// Mocha's yara highlight is yellow, as a background.
	if open, _ := tk.SGR(Yara); !strings.Contains(open, "48;2;249;226;175") {
		t.Errorf("yara SGR %q", open)
	}
}

func TestMonoHasNoColour(t *testing.T) {
	tk := Resolve(MonoTheme())
	for _, r := range Roles() {
		open, _ := tk.SGR(r)
		if strings.Contains(open, "38;") || strings.Contains(open, "48;") {
			t.Errorf("role %d: mono SGR has colour: %q", r, open)
		}
	}
	if open, _ := tk.SGR(Selection); open == "" {
		t.Error("mono selection is invisible")
	}
}

// TestPaint: every cell of a painted string sits on the fill, with the
// theme's text colour where no role set one: the fill is put on at the
// start of each line and again after every reset, text with a background
// of its own keeps it, the line ends reset, and a mono theme paints
// nothing.
func TestPaint(t *testing.T) {
	tk := Resolve(Mocha())
	side := tk.fills[FillSide]
	if side != "\x1b[38;2;205;214;244;48;2;24;24;37m" {
		t.Fatalf("the Evidence panel's fill: %q", side)
	}
	in := "plain " + tk.Render(Rare, "red") + " and " + tk.Render(Cursor, "cursor") + "\nsecond"
	got := tk.Paint(in, FillSide)
	lines := strings.Split(got, "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, side) || !strings.HasSuffix(l, sgrReset) {
			t.Errorf("line %q does not start with the fill and end reset", l)
		}
	}
	cur, _ := tk.SGR(Cursor)
	if !strings.Contains(lines[0], sgrReset+side+" and "+cur+"cursor"+sgrReset+side) {
		t.Errorf("the fill is not put back after a role: %q", lines[0])
	}
	seen := map[string]bool{}
	for f := range numFills {
		if tk.fills[f] == "" || seen[tk.fills[f]] {
			t.Errorf("fill %d is empty or the same as another: %q", f, tk.fills[f])
		}
		seen[tk.fills[f]] = true
	}
	if mono := Resolve(MonoTheme()); mono.Paint(in, FillSide) != in {
		t.Error("a mono theme painted")
	}
	// Every built-in tells its five surfaces apart.
	for _, n := range Names() {
		th, _ := Builtin(n)
		if th.Mono {
			continue
		}
		s := th.Surfaces
		set := map[string]bool{th.Base.BG: true, s.Bar: true, s.BarLow: true, s.Side: true, s.Info: true}
		if len(set) != 5 {
			t.Errorf("theme %s: two parts of the screen share a background: %+v on %s", n, s, th.Base.BG)
		}
	}
}

func TestThemeFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A file sets what it wants; the rest is mocha's.
	write("dusk.toml", "about = \"mine\"\n[base]\nbg = \"#101010\"\n[surfaces]\nbar_low = \"#202020\"\n[lint]\npass = \"#00ff00\"\n")
	th, err := Load(dir, "dusk")
	if err != nil {
		t.Fatal(err)
	}
	if th.Name != "dusk" || th.Base.BG != "#101010" || th.Surfaces.BarLow != "#202020" || th.Lint.Pass != "#00ff00" || th.Base.FG != Mocha().Base.FG {
		t.Errorf("dusk: %+v", th)
	}
	// A built-in comes from Load too, and a missing theme says where it looked.
	if th, err := Load(dir, "gruvbox"); err != nil || th.Name != "gruvbox" {
		t.Errorf("gruvbox: %v", err)
	}
	if _, err := Load(dir, "nope"); err == nil || !strings.Contains(err.Error(), "nope.toml") {
		t.Errorf("missing: %v", err)
	}
	if _, err := Load(dir, "../x"); err == nil {
		t.Error("a path was taken as a theme name")
	}
	// Each way a file is refused names what is wrong.
	write("badcol.toml", "[evidence]\nyara = \"yellow\"\n")
	write("badkey.toml", "[base]\nbgg = \"#101010\"\n")
	write("badname.toml", "name = \"other\"\n")
	write("badtoml.toml", "[base\n")
	write("latte.toml", "[base]\nbg = \"#101010\"\n")
	write("Bad Name.toml", "")
	write("plain.toml", "mono = true\n")
	write("monocol.toml", "mono = true\n[base]\nbg = \"#101010\"\n")
	write("notes.txt", "not a theme")
	want := map[string]string{
		"badcol": "evidence.yara", "badkey": "base.bgg", "badname": "badname.toml", "badtoml": "",
		"latte": "built-in", "Bad Name": "lower-case", "monocol": "mono theme sets base.bg",
	}
	got := map[string]Entry{}
	list := List(dir)
	for i, e := range list {
		if i < len(Names()) {
			if e.Name != Names()[i] || e.File || e.Theme == nil || e.Err != nil {
				t.Errorf("built-in %d: %+v", i, e)
			}
			continue
		}
		if !e.File || (e.Theme == nil) == (e.Err == nil) {
			t.Errorf("file entry %+v", e)
		}
		got[e.Name] = e
	}
	if len(got) != len(want)+2 {
		t.Errorf("file themes: %d listed, want %d", len(got), len(want)+2)
	}
	for name, part := range want {
		e, ok := got[name]
		if !ok || e.Err == nil || !strings.Contains(e.Err.Error(), part) {
			t.Errorf("%s: %+v, want an error with %q", name, e, part)
		}
	}
	if e := got["dusk"]; e.Err != nil || e.About != "mine" {
		t.Errorf("dusk entry: %+v", e)
	}
	if e := got["plain"]; e.Err != nil || !e.Theme.Mono {
		t.Errorf("plain entry: %+v", e)
	}
	// No home: the built-ins.
	if n := len(List("")); n != len(Names()) {
		t.Errorf("List(\"\"): %d", n)
	}
}

func TestThemeExportRoundTrip(t *testing.T) {
	// What export writes for a built-in reads back as the same theme under
	// a new name.
	for _, n := range Names() {
		th, _ := Builtin(n)
		th.Name = ""
		text, err := th.TOML()
		if err != nil {
			t.Fatal(err)
		}
		back, err := Parse("copy", text)
		if err != nil {
			t.Fatalf("%s: %v\n%s", n, err, text)
		}
		th.Name = "copy"
		if !reflect.DeepEqual(th, back) {
			t.Errorf("%s: round trip differs\n%s", n, text)
		}
	}
}

func FuzzParseTheme(f *testing.F) {
	for _, n := range Names() {
		th, _ := Builtin(n)
		text, _ := th.TOML()
		f.Add(text)
	}
	f.Add([]byte("mono = true\n[base]\nbg = 1\n"))
	f.Fuzz(func(t *testing.T, text []byte) {
		th, err := Parse("fuzz", text)
		if err != nil {
			return
		}
		if err := th.Validate(); err != nil {
			t.Fatalf("parsed theme does not validate: %v", err)
		}
		Resolve(th)
	})
}

// TestRenderEscResumes: an escape drawn by Esc inside a role ends with the
// Hidden role's own reset, and RenderEsc puts the role back on after it,
// so the rest of a cursor row is still the cursor's.
func TestRenderEscResumes(t *testing.T) {
	tk := Resolve(Mocha())
	open, _ := tk.SGR(Cursor)
	got := tk.RenderEsc(Cursor, "a"+tk.Esc("x\u202ey")+"b")
	if !strings.Contains(got, hiddenClose+open+"y") {
		t.Errorf("the cursor's role is not put back on after the escape: %q", got)
	}
	if tk.Clean(got) != got {
		t.Errorf("Clean changes an escaped row: %q", got)
	}
	if s := tk.Esc("plain"); s != "plain" {
		t.Errorf("Esc changed plain text: %q", s)
	}
}
