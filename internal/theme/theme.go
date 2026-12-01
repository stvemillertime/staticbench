// Package theme maps semantic roles to colours. Views
// never name a colour: they ask Tokens for a role's style, or for its SGR
// prefix on hot paths such as hex rows.
package theme

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"charm.land/lipgloss/v2"
)

// Theme is a theme file's contents: colours as "#rrggbb", or "" for none.
// Field groups mirror the theme file's TOML tables.
type Theme struct {
	Name string `toml:"name,omitempty"`
	// About says what a theme file's theme is, in a few words, for the
	// Settings screen. Built-ins have theirs in About().
	About string `toml:"about,omitempty"`
	// Mono themes draw with attributes only (bold, underline), no colour.
	Mono bool `toml:"mono,omitempty"`
	Base struct {
		BG     string `toml:"bg,omitempty"`
		FG     string `toml:"fg,omitempty"`
		Dim    string `toml:"dim,omitempty"`
		Border string `toml:"border,omitempty"`
		Focus  string `toml:"focus,omitempty"`
		// Link is the colour of text that can be clicked and is not a
		// filled block: a tab that is not showing, a breadcrumb, a column
		// heading that sorts. Dim text is
		// never a thing to click.
		Link string `toml:"link,omitempty"`
	} `toml:"base,omitempty"`
	// Surfaces are the backgrounds that tell the parts of the screen
	// apart: the bars at the top (the sample tabs and the
	// toolbar), the bars at the bottom (hints, tray, status), the
	// Evidence panel, the Inspector panel, and a button. The center
	// panel is Base.BG. Once nothing painted a background, so
	// every part was the terminal's own colour and a light theme was dark
	// text on whatever the terminal had.
	Surfaces struct {
		Bar    string `toml:"bar,omitempty"`
		BarLow string `toml:"bar_low,omitempty"`
		Side   string `toml:"side,omitempty"`
		Info   string `toml:"info,omitempty"`
		Button string `toml:"button,omitempty"`
	} `toml:"surfaces,omitempty"`
	Evidence struct {
		Yara      string `toml:"yara,omitempty"`
		Capa      string `toml:"capa,omitempty"`
		Feature   string `toml:"feature,omitempty"`
		String    string `toml:"string,omitempty"`
		Region    string `toml:"region,omitempty"`
		Flag      string `toml:"flag,omitempty"`
		Selection string `toml:"selection,omitempty"`
	} `toml:"evidence,omitempty"`
	Prevalence struct {
		Rare     string `toml:"rare,omitempty"`
		Uncommon string `toml:"uncommon,omitempty"`
		Common   string `toml:"common,omitempty"`
		// Unique: a badge of all zeros, evidence no corpus file has.
		Unique string `toml:"unique,omitempty"`
	} `toml:"prevalence,omitempty"`
	// Counts colours the corpus counts of a prevalence badge by what
	// they count: malware files, goodware files. A
	// count of zero is drawn dim.
	Counts struct {
		Mal  string `toml:"mal,omitempty"`
		Good string `toml:"good,omitempty"`
	} `toml:"counts,omitempty"`
	Entropy struct {
		Low  string `toml:"low,omitempty"`
		High string `toml:"high,omitempty"`
	} `toml:"entropy,omitempty"`
	// Regions colours the region classifier's classes in the hex view's
	// Map column; padding is drawn dim.
	Regions struct {
		Code    string `toml:"code,omitempty"`
		Data    string `toml:"data,omitempty"`
		Packed  string `toml:"packed,omitempty"`
		Payload string `toml:"payload,omitempty"`
	} `toml:"regions,omitempty"`
	// Syntax colours the rule wizard's YARA-X text.
	Syntax struct {
		Keyword  string `toml:"keyword,omitempty"`
		Literal  string `toml:"literal,omitempty"`
		Number   string `toml:"number,omitempty"`
		Variable string `toml:"variable,omitempty"`
		Comment  string `toml:"comment,omitempty"`
	} `toml:"syntax,omitempty"`
	// Lint marks the wizard's lint findings; Pass its passing tests and
	// goals.
	Lint struct {
		Error   string `toml:"error,omitempty"`
		Warning string `toml:"warning,omitempty"`
		Pass    string `toml:"pass,omitempty"`
	} `toml:"lint,omitempty"`
}

// Mocha is the default dark theme.
func Mocha() *Theme {
	t := &Theme{Name: "mocha"}
	t.Base.BG, t.Base.FG, t.Base.Dim, t.Base.Border, t.Base.Focus = "#1e1e2e", "#cdd6f4", "#6c7086", "#45475a", "#89b4fa"
	t.Base.Link = "#74c7ec"
	t.Surfaces.Bar, t.Surfaces.BarLow, t.Surfaces.Side, t.Surfaces.Info, t.Surfaces.Button = "#313244", "#292c3c", "#181825", "#231f30", "#45475a"
	t.Evidence.Yara, t.Evidence.Capa, t.Evidence.Feature, t.Evidence.Flag, t.Evidence.Selection = "#f9e2af", "#94e2d5", "#89dceb", "#cba6f7", "#585b70"
	t.Evidence.String, t.Evidence.Region = "#a6e3a1", "#b4befe"
	t.Prevalence.Rare, t.Prevalence.Uncommon, t.Prevalence.Common, t.Prevalence.Unique = "#f38ba8", "#fab387", "#6c7086", "#cba6f7"
	t.Counts.Mal, t.Counts.Good = "#f38ba8", "#a6e3a1"
	t.Entropy.Low, t.Entropy.High = "#1e66f5", "#d20f39"
	t.Regions.Code, t.Regions.Data, t.Regions.Packed, t.Regions.Payload = "#89b4fa", "#a6adc8", "#f38ba8", "#fab387"
	t.Syntax.Keyword, t.Syntax.Literal, t.Syntax.Number, t.Syntax.Variable, t.Syntax.Comment = "#cba6f7", "#a6e3a1", "#fab387", "#89dceb", "#6c7086"
	t.Lint.Error, t.Lint.Warning, t.Lint.Pass = "#f38ba8", "#f9e2af", "#a6e3a1"
	return t
}

// MonoTheme has no colour at all: bold and underline only. Golden tests
// render with it.
func MonoTheme() *Theme { return &Theme{Name: "mono", Mono: true} }

// palette is a built-in theme as its colours: the base five, then one
// colour for each kind of thing the roles draw.
type palette struct {
	bg, fg, dim, border, focus                    string
	red, orange, yellow, green, teal, blue, mauve string
	selection                                     string
	bar, barLow, side, info, button               string
}

// fromPalette lays a palette out over the roles the way Mocha does, so
// every built-in theme reads the same: red is malware and errors, green is
// goodware and passes, yellow is a rule hit, and so on.
func fromPalette(name string, p palette) *Theme {
	t := &Theme{Name: name}
	t.Base.BG, t.Base.FG, t.Base.Dim, t.Base.Border, t.Base.Focus = p.bg, p.fg, p.dim, p.border, p.focus
	// The link colour is the palette's teal, or its blue where the teal is
	// the focus colour: a colour apart from the active tab's.
	t.Base.Link = p.teal
	if strings.EqualFold(p.teal, p.focus) {
		t.Base.Link = p.blue
	}
	t.Surfaces.Bar, t.Surfaces.BarLow, t.Surfaces.Side, t.Surfaces.Info, t.Surfaces.Button = p.bar, p.barLow, p.side, p.info, p.button
	t.Evidence.Yara, t.Evidence.Capa, t.Evidence.Feature, t.Evidence.Flag, t.Evidence.Selection = p.yellow, p.teal, p.blue, p.mauve, p.selection
	t.Evidence.String, t.Evidence.Region = p.green, p.mauve
	t.Prevalence.Rare, t.Prevalence.Uncommon, t.Prevalence.Common, t.Prevalence.Unique = p.red, p.orange, p.dim, p.mauve
	t.Counts.Mal, t.Counts.Good = p.red, p.green
	t.Entropy.Low, t.Entropy.High = p.blue, p.red
	t.Regions.Code, t.Regions.Data, t.Regions.Packed, t.Regions.Payload = p.blue, p.dim, p.red, p.orange
	t.Syntax.Keyword, t.Syntax.Literal, t.Syntax.Number, t.Syntax.Variable, t.Syntax.Comment = p.mauve, p.green, p.orange, p.teal, p.dim
	t.Lint.Error, t.Lint.Warning, t.Lint.Pass = p.red, p.yellow, p.green
	return t
}

// builtins are the themes other than mocha and mono (the
// TOML themes are in file.go). Each is a known
// terminal palette, so it sits well beside the analyst's other tools. A
// colour is a shade off the published one only where TestBuiltinsContrast
// asked for it (latte's accents and dim, tokyo-night's and one-dark's dim).
var builtins = map[string]palette{
	"latte": {bg: "#eff1f5", fg: "#4c4f69", dim: "#7c7f93", border: "#bcc0cc", focus: "#1e66f5",
		red: "#d20f39", orange: "#d9520a", yellow: "#b5750f", green: "#2f8a1e", teal: "#179299", blue: "#1a7f93", mauve: "#8839ef", selection: "#ccd0da",
		bar: "#ccd0da", barLow: "#dce0e8", side: "#e4e8f1", info: "#ece6f2", button: "#c6cad6"},
	"tokyo-night": {bg: "#1a1b26", fg: "#c0caf5", dim: "#636da6", border: "#3b4261", focus: "#7aa2f7",
		red: "#f7768e", orange: "#ff9e64", yellow: "#e0af68", green: "#9ece6a", teal: "#73daca", blue: "#7dcfff", mauve: "#bb9af7", selection: "#283457",
		bar: "#24283b", barLow: "#1f2335", side: "#16161e", info: "#1e1a2e", button: "#3b4261"},
	"gruvbox": {bg: "#282828", fg: "#ebdbb2", dim: "#928374", border: "#504945", focus: "#83a598",
		red: "#fb4934", orange: "#fe8019", yellow: "#fabd2f", green: "#b8bb26", teal: "#8ec07c", blue: "#83a598", mauve: "#d3869b", selection: "#504945",
		bar: "#3c3836", barLow: "#32302f", side: "#1d2021", info: "#2a2520", button: "#504945"},
	"kanagawa": {bg: "#1f1f28", fg: "#dcd7ba", dim: "#727169", border: "#54546d", focus: "#7e9cd8",
		red: "#e46876", orange: "#ffa066", yellow: "#e6c384", green: "#98bb6c", teal: "#7aa89f", blue: "#7fb4ca", mauve: "#957fb8", selection: "#2d4f67",
		bar: "#2a2a37", barLow: "#252530", side: "#16161d", info: "#221d2b", button: "#54546d"},
	"rose-pine": {bg: "#191724", fg: "#e0def4", dim: "#6e6a86", border: "#403d52", focus: "#9ccfd8",
		red: "#eb6f92", orange: "#ebbcba", yellow: "#f6c177", green: "#95b1ac", teal: "#9ccfd8", blue: "#3e8fb0", mauve: "#c4a7e7", selection: "#403d52",
		bar: "#26233a", barLow: "#1f1d2e", side: "#13111c", info: "#21202e", button: "#403d52"},
	"everforest": {bg: "#2d353b", fg: "#d3c6aa", dim: "#859289", border: "#475258", focus: "#7fbbb3",
		red: "#e67e80", orange: "#e69875", yellow: "#dbbc7f", green: "#a7c080", teal: "#83c092", blue: "#7fbbb3", mauve: "#d699b6", selection: "#475258",
		bar: "#3d484d", barLow: "#343f44", side: "#232a2e", info: "#30333f", button: "#4a555b"},
	"nord": {bg: "#2e3440", fg: "#d8dee9", dim: "#7b88a1", border: "#434c5e", focus: "#88c0d0",
		red: "#bf616a", orange: "#d08770", yellow: "#ebcb8b", green: "#a3be8c", teal: "#8fbcbb", blue: "#81a1c1", mauve: "#b48ead", selection: "#434c5e",
		bar: "#3b4252", barLow: "#353b49", side: "#272c36", info: "#2f3140", button: "#4c566a"},
	"dracula": {bg: "#282a36", fg: "#f8f8f2", dim: "#6272a4", border: "#44475a", focus: "#bd93f9",
		red: "#ff5555", orange: "#ffb86c", yellow: "#f1fa8c", green: "#50fa7b", teal: "#8be9fd", blue: "#bd93f9", mauve: "#ff79c6", selection: "#44475a",
		bar: "#343746", barLow: "#2e303d", side: "#21222c", info: "#2b2536", button: "#44475a"},
	"one-dark": {bg: "#282c34", fg: "#abb2bf", dim: "#7f848e", border: "#3e4451", focus: "#61afef",
		red: "#e06c75", orange: "#d19a66", yellow: "#e5c07b", green: "#98c379", teal: "#56b6c2", blue: "#61afef", mauve: "#c678dd", selection: "#3e4451",
		bar: "#353b45", barLow: "#2f343d", side: "#21252b", info: "#2a2733", button: "#3b414d"},
	"github-dark": {bg: "#0d1117", fg: "#e6edf3", dim: "#7d8590", border: "#30363d", focus: "#58a6ff",
		red: "#ff7b72", orange: "#ffa657", yellow: "#e3b341", green: "#3fb950", teal: "#39c5cf", blue: "#79c0ff", mauve: "#d2a8ff", selection: "#1f3a5f",
		bar: "#21262d", barLow: "#161b22", side: "#010409", info: "#151226", button: "#30363d"},
	"high-contrast": {bg: "#000000", fg: "#ffffff", dim: "#b0b0b0", border: "#808080", focus: "#00d7ff",
		red: "#ff5f5f", orange: "#ffaf00", yellow: "#ffff00", green: "#5fff5f", teal: "#00ffd7", blue: "#5fafff", mauve: "#ff87ff", selection: "#444444",
		bar: "#262626", barLow: "#1c1c1c", side: "#0a0a1a", info: "#1a0a1a", button: "#444444"},
}

// Names lists the built-in themes, the default first.
func Names() []string {
	return []string{"mocha", "latte", "tokyo-night", "gruvbox", "kanagawa", "rose-pine", "everforest", "nord", "dracula", "one-dark", "github-dark", "high-contrast", "mono"}
}

// About is a built-in theme in a few words, for the Settings screen.
func About(name string) string {
	switch name {
	case "mocha":
		return "dark, soft colours (the default)"
	case "latte":
		return "light background"
	case "tokyo-night":
		return "dark navy, neon accents"
	case "gruvbox":
		return "dark, warm colours"
	case "kanagawa":
		return "dark ink, muted Japanese colours"
	case "rose-pine":
		return "dark plum, soft rose and gold"
	case "everforest":
		return "dark green-grey, gentle on the eyes"
	case "nord":
		return "dark slate, cool arctic blues"
	case "dracula":
		return "dark, vivid purple and pink"
	case "one-dark":
		return "dark grey, the Atom colours"
	case "github-dark":
		return "near-black, GitHub's colours"
	case "high-contrast":
		return "black background, bright colours"
	case "mono":
		return "no colour: bold and underline only"
	}
	return ""
}

// Builtin returns a built-in theme by name ("" is mocha).
func Builtin(name string) (*Theme, error) {
	switch name {
	case "mocha", "":
		return Mocha(), nil
	case "mono":
		return MonoTheme(), nil
	}
	if p, ok := builtins[name]; ok {
		return fromPalette(name, p), nil
	}
	return nil, fmt.Errorf("theme: no built-in theme %q (the themes are %s)", name, strings.Join(Names(), ", "))
}

// Validate checks that every colour is "#rrggbb" (or that a mono theme has
// none).
func (t *Theme) Validate() error {
	cols := t.colours()
	for _, name := range slices.Sorted(maps.Keys(cols)) {
		v := cols[name]
		switch {
		case t.Mono && v != "":
			return fmt.Errorf("theme %s: mono theme sets %s", t.Name, name)
		case !t.Mono && !isHex(v):
			return fmt.Errorf("theme %s: %s = %q, want #rrggbb", t.Name, name, v)
		}
	}
	return nil
}

func (t *Theme) colours() map[string]string {
	return map[string]string{
		"base.bg": t.Base.BG, "base.fg": t.Base.FG, "base.dim": t.Base.Dim, "base.border": t.Base.Border, "base.focus": t.Base.Focus, "base.link": t.Base.Link,
		"surfaces.bar": t.Surfaces.Bar, "surfaces.bar_low": t.Surfaces.BarLow, "surfaces.side": t.Surfaces.Side,
		"surfaces.info": t.Surfaces.Info, "surfaces.button": t.Surfaces.Button,
		"evidence.yara": t.Evidence.Yara, "evidence.capa": t.Evidence.Capa, "evidence.feature": t.Evidence.Feature,
		"evidence.string": t.Evidence.String, "evidence.region": t.Evidence.Region,
		"evidence.flag": t.Evidence.Flag, "evidence.selection": t.Evidence.Selection,
		"prevalence.rare": t.Prevalence.Rare, "prevalence.uncommon": t.Prevalence.Uncommon, "prevalence.common": t.Prevalence.Common, "prevalence.unique": t.Prevalence.Unique,
		"counts.mal": t.Counts.Mal, "counts.good": t.Counts.Good,
		"entropy.low": t.Entropy.Low, "entropy.high": t.Entropy.High,
		"regions.code": t.Regions.Code, "regions.data": t.Regions.Data, "regions.packed": t.Regions.Packed, "regions.payload": t.Regions.Payload,
		"syntax.keyword": t.Syntax.Keyword, "syntax.literal": t.Syntax.Literal, "syntax.number": t.Syntax.Number,
		"syntax.variable": t.Syntax.Variable, "syntax.comment": t.Syntax.Comment,
		"lint.error": t.Lint.Error, "lint.warning": t.Lint.Warning, "lint.pass": t.Lint.Pass,
	}
}

func isHex(s string) bool {
	if len(s) != 7 || s[0] != '#' {
		return false
	}
	return strings.Trim(strings.ToLower(s[1:]), "0123456789abcdef") == ""
}

// Role is a semantic slot that views draw with.
type Role int

const (
	Text Role = iota
	Dim
	Border
	BorderFocus
	Title
	TitleFocus
	TabActive
	TabInactive
	Status // status bar and tray
	StatusKey
	Yara // evidence highlights: background, as in hex and strings
	Capa
	Feature
	String
	Region
	Flag
	Selection
	Cursor // the cursor cell in hex and the cursor row in lists
	Rare   // prevalence: foreground
	Uncommon
	Common
	EntropyLow
	EntropyHigh
	// Mark underlines spans of evidence other than the selected one, where
	// the selected evidence's background wins.
	Mark
	// Rule text in the wizard, and its lint marks.
	SynKeyword
	SynLiteral
	SynNumber
	SynVariable
	SynComment
	LintError
	LintWarning
	// A passing unit test, goal or verdict in the wizard's test results.
	TestPass
	// Region classes in the hex view's Map column: foreground.
	RegionCode
	RegionData
	RegionPacked
	RegionPayload
	// Changed marks the bytes that differ from the other sample of a
	// diff: a background, over evidence highlights.
	Changed
	// The counts of a prevalence badge (5m 0g): foreground.
	CountMal
	CountGood
	// A button (a toolbar entry that can run), a button that cannot, and
	// a tag: the filled label that names the mode in the status line and
	// the kind of thing under the cursor in the hint line.
	Button
	ButtonOff
	Tag
	// ButtonOn is a toolbar page button whose page is the one the center
	// panel shows: the filled label of the focus colour, as
	// the focused panel's title is.
	ButtonOn
	// Unique is a prevalence badge of all zeros (0m 0f 0g): no file of any
	// corpus has the evidence, so it is this sample's alone.
	Unique
	// Hidden is a sample's control or hidden character, drawn as an escape
	// (\u202e, \x1b) by Tokens.Esc: the warning
	// colour, in bold; in mono, bold italic.
	Hidden
	// The Strings view's kinds that are not plain file text:
	// the kind cell and the string take the
	// kind's colour, a foreground. Wide is UTF-16, UTF8 text beyond
	// ASCII, Dotnet a .NET user string, Stack one a deobfuscation built
	// (stack, tight, decoded) and Lang one from a Go or Rust string table.
	// They take colours the theme already has; mono tells them apart with
	// bold, italic and underline.
	KindWide
	KindUTF8
	KindDotnet
	KindStack
	KindLang
	// A FLOSS tag by class: TagAPI a Windows API name (#winapi), TagLib
	// where the string belongs (#code, #reloc, #msvc, a library's name).
	// #capa is Rare and the noise tags Dim.
	TagAPI
	TagLib
	// What can be clicked looks it. A chip
	// holds a value and a click changes it: written "[all]", a filled
	// block as a button is, but not bold; ChipOn is the chosen one of a
	// group, or a value that is not the default. Head is a column heading
	// that sorts (the link colour, underlined) and HeadOn the column the
	// list is sorted by. A tab that is not showing is TabInactive, in the
	// link colour.
	Chip
	ChipOn
	Head
	HeadOn
	// Link is text that a click acts on and that is no tab, chip or
	// sort heading: a heading that folds, a
	// fold's ▸ or ▾, a "+8 more"
	// row, a hint's label, a Settings row's name. The link colour; a mono
	// theme underlines it.
	Link
	// Found is what a search found in a view that keeps its rows (the
	// bytes in Hex, the line in Dis): a background,
	// in the colour of a passing test, over evidence highlights. A mono
	// theme draws it reversed and underlined.
	Found
	// Section is a section's heading inside a panel (the Inspector's
	// PREVALENCE, MATCHES): the link colour in
	// bold, so it stands over the rows under it. It is not clickable.
	Section
	// Space is a space of a sample's string drawn as a centre dot
	// (SpaceDot) by Tokens.EscSpaces: the dim
	// colour, a foreground alone, so the dot is fainter than the string
	// around it and a real "·" of the sample is told from it. Mono: faint.
	Space
	numRoles
)

// Roles lists every role, for tests and theme previews.
func Roles() []Role {
	rs := make([]Role, numRoles)
	for i := range rs {
		rs[i] = Role(i)
	}
	return rs
}

// Tokens are a theme resolved to styles once, so drawing never parses a
// colour.
type Tokens struct {
	Name   string
	styles [numRoles]lipgloss.Style
	sgr    [numRoles][2]string
	// fills are the background sequences Paint puts on; all empty for a
	// mono theme.
	fills [numFills]string
	// filled: the theme has colour, so a button is a filled block.
	filled bool
	// known are the escape sequences the theme writes: Clean keeps these
	// and drops any other.
	known map[string]bool
}

// Resolve builds Tokens for t.
func Resolve(t *Theme) *Tokens {
	tk := &Tokens{Name: t.Name, filled: !t.Mono}
	base := lipgloss.NewStyle()
	if t.Mono {
		bold := base.Bold(true)
		ul := base.Underline(true)
		tk.styles = [numRoles]lipgloss.Style{
			Text: base, Dim: base, Border: base, BorderFocus: bold, Title: base, TitleFocus: bold,
			TabActive: bold.Underline(true), TabInactive: ul, Status: base, StatusKey: bold,
			Yara: ul, Capa: ul, Feature: ul, String: ul, Region: ul, Flag: bold, Selection: bold.Underline(true), Cursor: base.Reverse(true),
			Rare: bold, Uncommon: base, Common: base, EntropyLow: base, EntropyHigh: bold, Mark: ul,
			SynKeyword: bold, SynLiteral: base, SynNumber: base, SynVariable: base, SynComment: base,
			LintError: bold, LintWarning: ul, TestPass: base,
			RegionCode: base, RegionData: base, RegionPacked: bold, RegionPayload: bold.Underline(true),
			Changed: bold, CountMal: bold, CountGood: base,
			Button: bold, ButtonOff: base, Tag: bold, Unique: bold, ButtonOn: bold.Underline(true),
			Hidden:   bold.Italic(true),
			KindWide: base.Italic(true), KindUTF8: ul, KindDotnet: bold, KindStack: bold.Underline(true), KindLang: ul.Italic(true),
			TagAPI: ul, TagLib: base.Italic(true),
			Chip: base, ChipOn: bold, Head: ul, HeadOn: bold.Underline(true), Link: ul,
			Found:   base.Reverse(true).Underline(true),
			Section: bold,
			Space:   base.Faint(true),
		}
	} else {
		c := lipgloss.Color
		fg := func(h string) lipgloss.Style { return base.Foreground(c(h)) }
		// Highlights put the theme background colour on the role colour.
		bg := func(h string) lipgloss.Style { return base.Background(c(h)).Foreground(c(t.Base.BG)) }
		tk.styles = [numRoles]lipgloss.Style{
			Text: fg(t.Base.FG), Dim: fg(t.Base.Dim), Border: fg(t.Base.Border), BorderFocus: fg(t.Base.Focus),
			Title: fg(t.Base.FG), TitleFocus: fg(t.Base.Focus).Bold(true),
			TabActive: fg(t.Base.Focus).Bold(true).Underline(true), TabInactive: fg(t.Base.Link),
			Status: fg(t.Base.Dim), StatusKey: fg(t.Base.Focus),
			Yara: bg(t.Evidence.Yara), Capa: bg(t.Evidence.Capa), Feature: bg(t.Evidence.Feature),
			String: bg(t.Evidence.String), Region: bg(t.Evidence.Region), Flag: bg(t.Evidence.Flag),
			Selection: base.Background(c(t.Evidence.Selection)).Foreground(c(t.Base.FG)),
			Cursor:    bg(t.Base.Focus),
			Rare:      fg(t.Prevalence.Rare), Uncommon: fg(t.Prevalence.Uncommon), Common: fg(t.Prevalence.Common),
			EntropyLow: fg(t.Entropy.Low), EntropyHigh: fg(t.Entropy.High),
			Mark:       fg(t.Base.FG).Underline(true),
			SynKeyword: fg(t.Syntax.Keyword), SynLiteral: fg(t.Syntax.Literal), SynNumber: fg(t.Syntax.Number),
			SynVariable: fg(t.Syntax.Variable), SynComment: fg(t.Syntax.Comment),
			LintError: fg(t.Lint.Error).Bold(true), LintWarning: fg(t.Lint.Warning),
			TestPass:   fg(t.Lint.Pass),
			RegionCode: fg(t.Regions.Code), RegionData: fg(t.Regions.Data),
			RegionPacked: fg(t.Regions.Packed), RegionPayload: fg(t.Regions.Payload),
			Changed:  bg(t.Lint.Warning),
			CountMal: fg(t.Counts.Mal), CountGood: fg(t.Counts.Good),
			Button:    base.Background(c(t.Surfaces.Button)).Foreground(c(t.Base.FG)).Bold(true),
			ButtonOff: fg(t.Base.Dim),
			Tag:       bg(t.Base.Focus).Bold(true),
			ButtonOn:  bg(t.Base.Focus).Bold(true),
			Unique:    fg(t.Prevalence.Unique).Bold(true),
			Hidden:    fg(t.Lint.Warning).Bold(true),
			KindWide:  fg(t.Base.Focus), KindUTF8: fg(t.Evidence.Capa), KindDotnet: fg(t.Evidence.Flag),
			KindStack: fg(t.Prevalence.Uncommon), KindLang: fg(t.Evidence.String),
			TagAPI: fg(t.Evidence.Yara), TagLib: fg(t.Evidence.Feature),
			Chip:    base.Background(c(t.Surfaces.Button)).Foreground(c(t.Base.FG)),
			ChipOn:  bg(t.Base.Focus).Bold(true),
			Head:    fg(t.Base.Link).Underline(true),
			HeadOn:  fg(t.Base.Focus).Bold(true).Underline(true),
			Link:    fg(t.Base.Link),
			Found:   bg(t.Lint.Pass),
			Section: fg(t.Base.Link).Bold(true),
			Space:   fg(t.Base.Dim),
		}
	}
	if !t.Mono {
		for f, h := range map[Fill]string{FillBase: t.Base.BG, FillBar: t.Surfaces.Bar, FillBarLow: t.Surfaces.BarLow,
			FillSide: t.Surfaces.Side, FillInfo: t.Surfaces.Info} {
			// The fill carries the theme's text colour too: a view that
			// writes text in no role would otherwise get the terminal's
			// own, which a light theme cannot count on.
			var r, g, b, fr, fgc, fb int
			if _, err := fmt.Sscanf(h, "#%02x%02x%02x", &r, &g, &b); err != nil {
				continue
			}
			if _, err := fmt.Sscanf(t.Base.FG, "#%02x%02x%02x", &fr, &fgc, &fb); err != nil {
				continue
			}
			tk.fills[f] = fmt.Sprintf("\x1b[38;2;%d;%d;%d;48;2;%d;%d;%dm", fr, fgc, fb, r, g, b)
		}
	}
	const probe = "X" // never appears inside an SGR sequence
	for r := range numRoles {
		open, closeSeq, _ := strings.Cut(tk.styles[r].Render(probe), probe)
		tk.sgr[r] = [2]string{open, closeSeq}
	}
	for _, r := range []Role{Hidden, Space} {
		if tk.sgr[r][0] != "" {
			tk.sgr[r][1] = hiddenClose
		}
	}
	tk.known = map[string]bool{sgrReset: true}
	for _, p := range tk.sgr {
		for _, seq := range p {
			for _, one := range splitSeqs(seq) {
				tk.known[one] = true
			}
		}
	}
	for _, f := range tk.fills {
		if f != "" {
			tk.known[f] = true
		}
	}
	return tk
}

// Fill is a part of the screen with a background of its own.
type Fill int

const (
	FillBase   Fill = iota // the center panel, and anything with no surface of its own
	FillBar                // the top bars, and overlays (menus, the palette, editors)
	FillBarLow             // the bottom bars
	FillSide               // the Evidence panel
	FillInfo               // the Inspector panel
	numFills
)

// sgrReset is what every role's style ends with, but Hidden's.
const sgrReset = "\x1b[m"

// hiddenClose is what the Hidden role (and Space) ends with: a reset of its own, so
// Render and Paint can put the role and the fill around an escape back on
// after it, and leave every other reset as it is.
const hiddenClose = "\x1b[0m"

// Paint gives every cell of s the background of f: the fill is put on at
// the start of each line and again after every reset inside it, so text
// drawn with a foreground alone sits on it, and text with a background of
// its own (the cursor row, a highlight) keeps that. A mono theme paints
// nothing. It is what tells the bars and the panels apart.
func (tk *Tokens) Paint(s string, f Fill) string {
	fill := tk.fills[f]
	if fill == "" || s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(s)/4 + 64)
	for i, line := range strings.Split(s, "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(fill)
		if strings.Contains(line, hiddenClose) { // after an escape (Esc)
			line = strings.ReplaceAll(line, hiddenClose, hiddenClose+fill)
		}
		b.WriteString(strings.ReplaceAll(line, sgrReset, sgrReset+fill))
		b.WriteString(sgrReset)
	}
	return b.String()
}

// blockRole: the roles whose "[label]" a theme with colour draws as a
// filled block.
var blockRole = [numRoles]bool{Button: true, ButtonOff: true, Tag: true, ButtonOn: true, Chip: true, ChipOn: true}

// Block reports a role whose "[label]" is a filled block: a button or a
// chip. A view keeps it in its own role on the cursor's row, where the
// cursor's colours would leave it its brackets.
func Block(r Role) bool { return r < numRoles && blockRole[r] }

// Style is the role's style.
func (tk *Tokens) Style(r Role) lipgloss.Style { return tk.styles[r] }

// Render styles s with role r.
//
// A button is written "[label]" (the analyst could not tell
// that "‹index now›" in plain text was a button). In the roles Button,
// ButtonOff, ButtonOn, Tag, Chip and ChipOn (blockRole) a theme with colour draws the brackets as blank cells
// of the role's fill, so the label sits on a filled block of the same
// width; a mono theme has no fill and keeps the brackets.
func (tk *Tokens) Render(r Role, s string) string {
	if s == "" {
		return ""
	}
	if tk.filled && blockRole[r] && len(s) > 1 {
		if s[0] == '[' && s[len(s)-1] == ']' {
			s = " " + s[1:len(s)-1] + " "
		}
	}
	// Kept small enough to inline (no call): the callers' results then
	// often stay on the stack. Text that holds a sample's escapes goes
	// through RenderEsc.
	return tk.sgr[r][0] + s + tk.sgr[r][1]
}

// RenderEsc is Render of text that holds a sample's hidden characters
// drawn by Esc (and its spaces drawn by EscSpaces): each escape ends with the Hidden role's own reset
// (hiddenClose), and role r goes on again after it, so the rest of the
// row keeps its colour (a cursor row stays one). Other text is drawn as
// Render draws it.
func (tk *Tokens) RenderEsc(r Role, s string) string {
	if open := tk.sgr[r][0]; open != "" && strings.Contains(s, hiddenClose) {
		s = strings.ReplaceAll(s, hiddenClose, hiddenClose+open)
	}
	return tk.Render(r, s)
}

// SGR returns the escape sequences that open and close role r, for hot
// paths that build rows with a strings.Builder instead of rendering a style
// per cell. Both are empty for an unstyled role.
func (tk *Tokens) SGR(r Role) (open, closeSeq string) { return tk.sgr[r][0], tk.sgr[r][1] }
