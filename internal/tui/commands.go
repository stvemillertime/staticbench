package tui

import (
	"errors"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/evidence"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	"staticbench/internal/wizard"
)

// CommandID names a command. Keymaps, mouse bindings and the palette all
// resolve to command IDs, so every action has one implementation.
type CommandID string

// Args parameterise a command. A key binding carries fixed Args; a mouse
// gesture fills them from what was hit; zero Args mean "the focused panel".
type Args struct {
	Panel  layout.ID        // target panel; "" = focused
	Dir    layout.Direction // with HasDir: a geometric move
	HasDir bool
	View   int // 1-based view (tab) number; 0 = use Step
	Step   int // relative move: +1 next, -1 previous
	Axis   layout.Axis
	Delta  int          // cells to grow (negative shrinks)
	Split  *layout.Node // a dragged split; Size is A's new length
	Size   int

	// View commands.
	DX, DY int  // cursor or selection move
	Rows   int  // viewport scroll
	Point  bool // a mouse gesture: X, Y are the view-content cell
	X, Y   int
	Cursor bool // act on what is under the cursor (jump-to on Enter)
	// With HasOffset, a resolved jump target (the palette's ":" goto):
	// Length > 1 selects [Offset, Offset+Length).
	Offset    int64
	Length    int64
	HasOffset bool
	// With HasFunc, Func is a function start to open in the function view
	// (goto "fn:"); Offset is its file offset, which picks a fat slice.
	Func    uint64
	HasFunc bool
	// Key is an evidence key to select and jump to (goto "ev:").
	Key string
	// Str, with Key, shows the string in the Strings view (the jump
	// prompt's strings).
	Str    bool
	Prefix string // palette: the query it opens with (":" = goto)
	// NewTab opens a pivot sample in a new sample tab instead of in place.
	NewTab bool
	// Item names a cart item (the wizard's jump to an item).
	Item evidence.CartID
	// Name is a profile ID (profile.use, profile.save) or a filter
	// expression (profile.filter).
	Name string
	// Lens names the lens a profile command is for ("evidence.features");
	// "" is the one of the section under the cursor.
	Lens string
	// Text is the steps the recipe editor opens with (recipe.edit from a
	// plugin transform's menu or palette entry).
	Text string
}

// Binding is one way to invoke a command from the keyboard. Each binding is
// also one palette entry.
type Binding struct {
	// Keys are key sequences; tokens are Bubble Tea key strings separated by
	// spaces, so "ctrl+w h" is Ctrl-W then h.
	Keys  []string
	Args  Args
	Title string // palette text; defaults to the command's Title
	// Short is the label in the chord popup and the cheat sheet when the
	// title, cut down by shortLabel, does not say it well (keyhelp.go).
	Short string
}

// Command is one action.
type Command struct {
	ID       CommandID
	Title    string
	Bindings []Binding
	Run      func(a *App, args Args) tea.Cmd
	// Jump marks a command whose moves are recorded in the navigation
	// history (goto, evidence and match steps, breadcrumbs).
	Jump bool
	// Keep leaves the selection alone afterwards: the Inspector does not
	// follow the target view's cursor (history walks and tab switches
	// restore a selection of their own).
	Keep bool
}

// Registry holds every command, in registration order.
type Registry struct {
	cmds  []*Command
	byID  map[CommandID]*Command
	order map[CommandID]int // registration index, for the key help's order
	// now maps a key a binding was built with to the one config.toml's
	// [keys] gave it ("" for none); only remapped bindings are in it
	// (keys.go).
	now map[string]string
}

// NewRegistry makes an empty registry.
func NewRegistry() *Registry {
	return &Registry{byID: map[CommandID]*Command{}, order: map[CommandID]int{}}
}

// Register adds c. IDs are unique, and a command needs a title and a Run.
func (r *Registry) Register(c Command) error {
	switch {
	case c.ID == "" || c.Title == "" || c.Run == nil:
		return fmt.Errorf("tui: command %q needs an ID, a title and Run", c.ID)
	case r.byID[c.ID] != nil:
		return fmt.Errorf("tui: command %q registered twice", c.ID)
	}
	cp := c
	r.order[c.ID] = len(r.cmds)
	r.cmds = append(r.cmds, &cp)
	r.byID[c.ID] = &cp
	return nil
}

// Get looks a command up.
func (r *Registry) Get(id CommandID) (*Command, bool) {
	c, ok := r.byID[id]
	return c, ok
}

// All lists the commands in registration order.
func (r *Registry) All() []*Command { return r.cmds }

// PaletteEntry is one line of the command palette.
type PaletteEntry struct {
	Command CommandID
	Title   string
	Keys    []string
	Args    Args
	Sample  bool // a sample tab ("#" narrows to these)
	Profile bool // a filter profile ("%" narrows to these)
}

// Palette lists one entry per binding, so a palette pick runs exactly what
// the shown keys run.
func (r *Registry) Palette() []PaletteEntry {
	var out []PaletteEntry
	for _, c := range r.cmds {
		for _, b := range c.Bindings {
			title := b.Title
			if title == "" {
				title = c.Title
			}
			out = append(out, PaletteEntry{Command: c.ID, Title: title, Keys: b.Keys, Args: b.Args})
		}
	}
	return out
}

// Gesture and Target classify a mouse event for MouseBindings.
type Gesture int

const (
	Click Gesture = iota
	ShiftClick
	DoubleClick
	Drag
	Wheel
	RightClick
	BackButton    // the mouse's back (thumb) button, Bubble Tea's MouseBackward
	ForwardButton // the mouse's forward button, MouseForward
	MiddleClick   // opens in a new tab
)

type Target int

const (
	TargetPanel         Target = iota // anywhere in a panel not covered below
	TargetTitle                       // a panel's title row
	TargetTab                         // a view tab in a title
	TargetTabClose                    // the close button ("×") after an opened view's name
	TargetTabMore                     // the ›N chip at the end of a strip with no room for every tab
	TargetBorder                      // a split boundary
	TargetContent                     // a view's content; Zone says what is there
	TargetScrollTop                   // the scrollbar's first cell
	TargetScrollBottom                // the scrollbar's last cell
	TargetScrollUp                    // the scrollbar track above the thumb
	TargetScrollDown                  // the scrollbar track below the thumb
	TargetPaletteButton               // the tray's palette button
	TargetJumpButton                  // the tray's jump button
	TargetSampleTab                   // a sample tab in the header
	TargetSampleClose                 // a sample tab's close button ("×")
	TargetCrumb                       // a breadcrumb above the center view
	TargetCartTray                    // the tray's "Cart N"
	TargetJobsTray                    // the tray's "N jobs ▸"
	TargetJobCancel                   // a row's [Cancel] in the jobs list
	TargetToolMore                    // the toolbar's ›N, when it left buttons out
	TargetOpenButton                  // the status line's [ctrl+w O open anyway] (opengate.go)
	TargetStatusLine                  // the status line, the last row
	TargetAnywhere                    // gestures that do not depend on the pointer
)

// MouseBinding maps a gesture on a target (and, for content, a zone) to a
// command.
type MouseBinding struct {
	Gesture Gesture
	Target  Target
	Zone    views.Zone
	Command CommandID
}

// mouseBindings are the shell's mouse gestures. The
// router fills Args from the hit; TestCommandParity checks every command
// here is registered, and that every view command has one.
var mouseBindings = []MouseBinding{
	{Click, TargetPanel, 0, "panel.focus"},
	{Click, TargetTitle, 0, "panel.focus"},
	{Click, TargetTab, 0, "view.select"},
	{Click, TargetTabClose, 0, "view.close"},
	{Click, TargetTabMore, 0, "view.more"},
	{DoubleClick, TargetTitle, 0, "panel.zoom"},
	{Drag, TargetBorder, 0, "panel.resize"},

	{Click, TargetContent, views.ZoneData, "cursor.move"},
	{Click, TargetContent, views.ZoneAddress, "copy.offset"},
	{Click, TargetContent, views.ZoneSort, "strs.sort"},
	{Click, TargetContent, views.ZoneKind, "strs.kind"},
	{Click, TargetContent, views.ZoneMinLen, "strs.minlen"},
	{Click, TargetContent, views.ZoneStrWrap, "strs.wrap"},
	{Click, TargetContent, views.ZoneStrClear, "strs.clear"},
	{Click, TargetContent, views.ZoneDeob, "strings.floss"},
	{Click, TargetContent, views.ZoneFLOSSSource, "strs.source"},
	{Click, TargetContent, views.ZoneFLOSSTags, "strs.tags"},
	{Click, TargetContent, views.ZoneFLOSSSection, "strs.section"},
	{Click, TargetContent, views.ZoneFLOSSStructure, "strs.structure"},
	{ShiftClick, TargetContent, views.ZoneData, "sel.range"},
	{Click, TargetContent, views.ZoneMark, "view.fold"},
	{Click, TargetContent, views.ZoneMarkCart, "cart.toggle"},
	{Click, TargetContent, views.ZoneMarkCopy, "copy.line"},
	{Click, TargetContent, views.ZoneMarkYara, "cart.copy"},
	{Click, TargetContent, views.ZoneMarkClear, "marks.clear"},
	{Click, TargetContent, views.ZoneMarkUncart, "cart.remove"},
	{Click, TargetContent, views.ZoneCartAdd, "cart.add"},
	{Click, TargetContent, views.ZoneCartClear, "cart.clear"},
	{Click, TargetContent, views.ZoneMarkMutate, "strings.mutate"},
	{Click, TargetContent, views.ZoneWizMutate, "rule.mutate"},
	{Click, TargetContent, views.ZoneRuleClear, "rule.clear"},
	{Drag, TargetContent, views.ZoneData, "sel.range"},
	{DoubleClick, TargetContent, views.ZoneData, "jump.to"},
	{DoubleClick, TargetContent, views.ZoneAddress, "jump.to"},
	{Wheel, TargetContent, 0, "view.scroll"},
	{Click, TargetScrollTop, 0, "view.top"},
	{Click, TargetScrollBottom, 0, "view.bottom"},
	{Click, TargetScrollUp, 0, "view.page"},
	{Click, TargetScrollDown, 0, "view.page"},
	{Click, TargetPaletteButton, 0, "palette.open"},
	{Click, TargetJumpButton, 0, "jump.any"},
	{Click, TargetContent, views.ZoneFold, "view.fold"},
	{Click, TargetContent, views.ZoneMatch, "match.step"},
	{RightClick, TargetPanel, 0, "menu.open"},
	{Click, TargetSampleTab, 0, "tab.goto"},
	{Click, TargetSampleClose, 0, "tab.close"},
	{MiddleClick, TargetSampleTab, 0, "tab.close"},
	{Click, TargetCrumb, 0, "crumb.jump"},
	{Click, TargetContent, views.ZoneBadge, "pivot.open"},
	{MiddleClick, TargetContent, views.ZoneData, "sample.open"},
	{Click, TargetCartTray, 0, "cart.list"},
	{Click, TargetJobsTray, 0, "jobs.list"},
	{Click, TargetOpenButton, 0, "open-anyway"},
	{Click, TargetJobCancel, 0, "jobs.cancel"},
	{Click, TargetToolMore, 0, "toolbar.more"},
	{Click, TargetStatusLine, 0, "status.history"},
	{Click, TargetContent, views.ZoneHidden, "evidence.reveal"},
	{Click, TargetContent, views.ZoneSearchClear, "evidence.search.clear"},
	{Click, TargetContent, views.ZoneEvProfile, "profile.use"},
	{Click, TargetContent, views.ZoneFilter, "view.filter"},
	{Click, TargetContent, views.ZoneSettings, "jump.to"},
	{Click, TargetContent, views.ZoneWelcome, "jump.to"},
	{Click, TargetContent, views.ZonePlugin, "jump.to"},
	{Click, TargetContent, views.ZonePluginRedraw, "plugin.refresh"},
	{Click, TargetContent, views.ZoneWizTemplate, "wizard.template"},
	{Click, TargetContent, views.ZoneWizSlot, "wizard.slot"},
	{Click, TargetContent, views.ZoneWizMod, "wizard.mod"},
	{Click, TargetContent, views.ZoneWizGuard, "wizard.guard"},
	{Click, TargetContent, views.ZoneWizSize, "wizard.size"},
	{Click, TargetContent, views.ZoneWizN, "wizard.n"},
	{Click, TargetContent, views.ZoneWizInCode, "wizard.incode"},
	{Click, TargetContent, views.ZoneWizEdit, "wizard.edit"},
	{Click, TargetContent, views.ZoneWizText, "wizard.text"},
	{Click, TargetContent, views.ZoneWizUnhand, "wizard.unhand"},
	{Click, TargetContent, views.ZoneWizSave, "wizard.save"},
	{Click, TargetContent, views.ZoneWizTest, "wizard.test"},
	{Click, TargetContent, views.ZoneWizRef, "wizard.ref"},
	{Click, TargetContent, views.ZoneWizWiden, "wizard.widen"},
	{Click, TargetContent, views.ZoneWizLoosen, "wizard.loosen"},
	{Click, TargetContent, views.ZoneWizOpen, "sample.open"},
	{Click, TargetContent, views.ZoneWizVariant, "wizard.variant"},
	{Click, TargetContent, views.ZoneWizFork, "wizard.fork"},
	{Click, TargetContent, views.ZoneWizPick, "wizard.pick"},
	{Click, TargetContent, views.ZoneWizDrop, "wizard.drop"},
	{Click, TargetContent, views.ZoneWizPublish, "wizard.publish"},
	{Click, TargetContent, views.ZoneCartWizard, "wizard.open"},
	{Click, TargetContent, views.ZoneWizRuleClose, "wizard.close"},
	{Click, TargetContent, views.ZoneLibGroup, "library.group"},
	{Click, TargetContent, views.ZoneLibTest, "library.test"},
	{Click, TargetContent, views.ZoneLibProfile, "library.profile"},
	{Click, TargetContent, views.ZoneLibImport, "library.import"},
	{Click, TargetContent, views.ZoneQueueFolder, "queue.folder"},
	{Click, TargetContent, views.ZoneQueueStop, "queue.stop"},
	{Click, TargetContent, views.ZoneQueueShow, "queue.show"},
	{Click, TargetContent, views.ZoneLibOpen, "sample.open"},
	{Click, TargetContent, views.ZoneLibToggle, "library.toggle"},
	{Click, TargetContent, views.ZoneLibText, "wizard.text"},
	{Click, TargetContent, views.ZoneLibVersion, "library.version"},
	{Click, TargetContent, views.ZoneLibSave, "library.save"},
	{Click, TargetContent, views.ZoneLibUpdate, "library.update"},
	{Click, TargetContent, views.ZoneLibPublish, "wizard.publish"},
	{Click, TargetContent, views.ZoneLibRuleTest, "wizard.test"},
	{Click, TargetContent, views.ZoneLibWizard, "library.wizard"},
	{Click, TargetContent, views.ZoneLibNew, "rule.new"},
	{Click, TargetContent, views.ZoneLibMutate, "rule.mutate"},
	{Drag, TargetContent, views.ZoneLibHandle, "library.drawer"},
	{Click, TargetContent, views.ZoneBranch, "dis.follow"},
	{Click, TargetContent, views.ZoneXref, "xref.open"},
	{Click, TargetContent, views.ZoneBlock, "code.mark"},
	{Click, TargetContent, views.ZoneSplit, "pivot.split"},
	{Click, TargetContent, views.ZonePin, "pivot.pin"},
	{Click, TargetContent, views.ZoneDiffCommon, "diff.common"},
	{BackButton, TargetAnywhere, 0, "history.walk"},
	{ForwardButton, TargetAnywhere, 0, "history.walk"},
}

// tabGotoBindings are "g 1" … "g 9" and "alt+1" … "alt+9".
func tabGotoBindings() []Binding {
	out := make([]Binding, 0, 9)
	for n := 1; n <= 9; n++ {
		d := string(rune('0' + n))
		out = append(out, Binding{Keys: []string{"g " + d, "alt+" + d}, Args: Args{View: n}, Title: "Go to sample tab " + d})
	}
	return out
}

// mouseCommand is the command bound to a gesture on a target, or "".
func mouseCommand(g Gesture, t Target) CommandID { return mouseCommandZone(g, t, 0) }

// mouseCommandZone is mouseCommand for content, where the zone matters
// (Wheel binds every zone).
func mouseCommandZone(g Gesture, t Target, z views.Zone) CommandID {
	for _, b := range mouseBindings {
		if b.Gesture == g && b.Target == t && (b.Zone == z || g == Wheel) {
			return b.Command
		}
	}
	return ""
}

// builtinCommands are the shell's commands. Views add theirs in step 8.
func builtinCommands() []Command {
	dir := func(d layout.Direction) Args { return Args{Dir: d, HasDir: true} }
	views := make([]Binding, 0, 12)
	for n := 1; n <= 9; n++ {
		views = append(views, Binding{Keys: []string{fmt.Sprint(n)}, Args: Args{View: n}, Title: fmt.Sprintf("Switch to view %d", n)})
	}
	views = append(views,
		Binding{Keys: []string{"] v"}, Args: Args{Step: 1}, Title: "Next view"},
		Binding{Keys: []string{"[ v"}, Args: Args{Step: -1}, Title: "Previous view"})
	return []Command{
		{
			ID: "panel.focus", Title: "Focus panel",
			Bindings: []Binding{
				{Keys: []string{"ctrl+w h", "ctrl+w left"}, Args: dir(layout.Left), Title: "Focus panel left"},
				{Keys: []string{"ctrl+w j", "ctrl+w down"}, Args: dir(layout.Down), Title: "Focus panel below"},
				{Keys: []string{"ctrl+w k", "ctrl+w up"}, Args: dir(layout.Up), Title: "Focus panel above"},
				{Keys: []string{"ctrl+w l", "ctrl+w right"}, Args: dir(layout.Right), Title: "Focus panel right"},
				{Keys: []string{"ctrl+w w", "ctrl+w ctrl+w"}, Title: "Focus next panel"},
			},
			Run: (*App).cmdFocus,
		},
		{
			ID: "panel.resize", Title: "Resize panel",
			Bindings: []Binding{
				{Keys: []string{"ctrl+w >"}, Args: Args{Axis: layout.Horizontal, Delta: resizeStep}, Title: "Widen panel"},
				{Keys: []string{"ctrl+w <"}, Args: Args{Axis: layout.Horizontal, Delta: -resizeStep}, Title: "Narrow panel"},
				{Keys: []string{"ctrl+w +"}, Args: Args{Axis: layout.Vertical, Delta: 1}, Title: "Make panel taller"},
				{Keys: []string{"ctrl+w -"}, Args: Args{Axis: layout.Vertical, Delta: -1}, Title: "Make panel shorter"},
			},
			Run: (*App).cmdResize,
		},
		{
			ID: "panel.zoom", Title: "Zoom panel (toggle)",
			Bindings: []Binding{{Keys: []string{"z"}}},
			Run:      (*App).cmdZoom,
		},
		{
			ID: "view.select", Title: "Switch view",
			Bindings: views,
			Run:      (*App).cmdSelectView,
		},
		{
			ID: "view.more", Title: "Hidden tabs: list the views the panel's tab strip has no room for (its ›N chip)",
			Bindings: []Binding{{Keys: []string{"g >"}, Short: "Hidden tabs"}},
			Run:      (*App).cmdTabMore, Keep: true,
		},
		{
			ID: "analysis.open", Title: "Analysis: the sample's views in the center panel (Hex, Strings, Structures, Functions…)",
			Bindings: []Binding{{Keys: []string{"g a"}, Short: "Analysis page"}},
			Run:      (*App).cmdAnalysis, Keep: true,
		},
		{
			ID: "view.close", Title: "Close this view (a view plugin's tab): back to the view it was opened from",
			Bindings: []Binding{{Keys: []string{"ctrl+w c"}, Short: "Close this view"}},
			Run:      (*App).cmdCloseView, Keep: true,
		},
		{
			ID: "palette.open", Title: "Command palette",
			Bindings: []Binding{
				{Keys: []string{"ctrl+p"}, Title: "Command palette"},
				{Keys: []string{":"}, Args: Args{Prefix: ":"}, Title: "Command palette: goto"},
				{Keys: []string{"@"}, Args: Args{Prefix: "@"}, Title: "Command palette: evidence keys (@)"},
			},
			Run: (*App).cmdPalette,
		},
		{
			ID: "tab.select", Title: "Switch sample tab",
			Bindings: []Binding{
				{Keys: []string{"g t"}, Args: Args{Step: 1}, Title: "Next sample tab"},
				{Keys: []string{"g T"}, Args: Args{Step: -1}, Title: "Previous sample tab"},
			},
			Run: (*App).cmdTab, Keep: true,
		},
		{
			// A command of its own, so the chord popup lists "1–9" as one
			// row. Plain 1–9 are the center views; alt+digit needs a
			// terminal that sends it (Option as Meta on macOS).
			ID: "tab.goto", Title: "Go to sample tab 1–9",
			Bindings: tabGotoBindings(),
			Run:      (*App).cmdTab, Keep: true,
		},
		{
			ID: "tab.close", Title: "Close sample tab",
			Bindings: []Binding{{Keys: []string{"g q"}}},
			Run:      (*App).cmdTabClose, Keep: true,
		},
		{
			ID: "history.list", Title: "History list (every jump, across sample tabs)",
			Bindings: []Binding{{Keys: []string{"g j"}, Short: "History list"}},
			Run:      (*App).cmdHistList, Keep: true,
		},
		{
			ID: "file.open", Title: "Open file… (open tabs, recent files, browse)",
			Bindings: []Binding{{Keys: []string{"o"}, Short: "Open file…"}},
			Run:      (*App).cmdOpenPicker, Keep: true,
		},
		{
			// Ctrl-I is Tab in a legacy terminal; Bubble Tea v2 reports it as
			// "ctrl+i" only where the terminal answered its keyboard
			// enhancement request. Alt-Right needs a terminal that sends
			// it: Terminal.app sends ESC f for Option-Right, and nothing
			// like alt unless Option is Meta. So "] ]" is the key every
			// terminal sends, with "[ [" beside it (docs/TERMINALS.md).
			ID: "history.walk", Title: "Navigation history",
			Bindings: []Binding{
				{Keys: []string{"ctrl+o", "[ [", "alt+left"}, Args: Args{Step: -1}, Title: "Back (previous jump)"},
				{Keys: []string{"ctrl+i", "] ]", "alt+right"}, Args: Args{Step: 1}, Title: "Forward (next jump)"},
			},
			Run: (*App).cmdHistory, Keep: true,
		},
		{
			ID: "menu.open", Title: "Context menu",
			Bindings: []Binding{{Keys: []string{"shift+f10", "g m"}, Short: "Context menu"}},
			Run:      (*App).cmdMenu,
		},
		{
			// "?" was pencilled in for reverse search;
			// search is not built, and the cheat sheet took the key.
			ID: "keys.sheet", Title: "Keys: cheat sheet",
			Bindings: []Binding{
				{Keys: []string{"?"}, Title: "Keys: cheat sheet for this view", Short: "Keys for this view"},
				{Keys: []string{"g ?"}, Args: Args{Name: "all"}, Title: "Keys: cheat sheet for every view", Short: "Keys for every view"},
			},
			Run: (*App).cmdKeySheet, Keep: true,
		},
		{
			ID: "app.quit", Title: "Quit",
			Bindings: []Binding{{Keys: []string{"ctrl+c", "ctrl+q"}}},
			Run:      func(*App, Args) tea.Cmd { return tea.Quit },
		},
	}
}

// viewCommands act on the target panel's active view (keys: the focused
// one; mouse: the one under the pointer). The
// g / gg conflict is resolved as vim does: g is a prefix, gg goes to the top
// and go ("go to byte", vim's :goto) opens jump-to.
func viewCommands() []Command {
	mv := func(dx, dy int) Args { return Args{DX: dx, DY: dy} }
	return []Command{
		{
			ID: "cursor.move", Title: "Move cursor",
			Bindings: []Binding{
				{Keys: []string{"h", "left"}, Args: mv(-1, 0), Title: "Cursor left"},
				{Keys: []string{"j", "down"}, Args: mv(0, 1), Title: "Cursor down"},
				{Keys: []string{"k", "up"}, Args: mv(0, -1), Title: "Cursor up"},
				{Keys: []string{"l", "right"}, Args: mv(1, 0), Title: "Cursor right"},
			},
			Run: (*App).cmdCursor,
		},
		{
			ID: "view.scroll", Title: "Scroll view",
			Bindings: []Binding{
				{Keys: []string{"ctrl+e"}, Args: Args{Rows: 1}, Title: "Scroll down one row"},
				{Keys: []string{"ctrl+y"}, Args: Args{Rows: -1}, Title: "Scroll up one row"},
			},
			Run: (*App).cmdScroll,
		},
		{
			ID: "view.page", Title: "Page view",
			Bindings: []Binding{
				{Keys: []string{"ctrl+d"}, Args: Args{Step: 1}, Title: "Half page down"},
				{Keys: []string{"ctrl+u"}, Args: Args{Step: -1}, Title: "Half page up"},
				{Keys: []string{"pgdown"}, Args: Args{Step: 2}, Title: "Page down"},
				{Keys: []string{"pgup"}, Args: Args{Step: -2}, Title: "Page up"},
			},
			Run: (*App).cmdPage,
		},
		{
			ID: "view.top", Title: "Go to top",
			Bindings: []Binding{{Keys: []string{"g g", "home"}, Short: "Top of view"}},
			Run:      (*App).cmdTop,
		},
		{
			ID: "view.bottom", Title: "Go to bottom",
			Bindings: []Binding{{Keys: []string{"G", "end"}, Short: "Bottom of view"}},
			Run:      (*App).cmdBottom,
		},
		{
			ID: "sel.range", Title: "Select bytes, or mark a run of rows in a list",
			Bindings: []Binding{
				{Keys: []string{"v"}, Short: "Start or clear a selection", Title: "Start or clear a selection; in a list, mark the row or unmark every row"},
				{Keys: []string{"shift+left"}, Args: mv(-1, 0), Title: "Extend selection left"},
				{Keys: []string{"shift+down"}, Args: mv(0, 1), Title: "Extend selection down"},
				{Keys: []string{"shift+up"}, Args: mv(0, -1), Title: "Extend selection up"},
				{Keys: []string{"shift+right"}, Args: mv(1, 0), Title: "Extend selection right"},
			},
			Run: (*App).cmdSelect,
		},
		{
			ID: "jump.to", Title: "Jump to",
			Bindings: []Binding{
				{Keys: []string{"g o", "ctrl+g"}, Title: "Jump to offset…"},
				{Keys: []string{"enter"}, Args: Args{Cursor: true}, Title: "Go to the bytes under the cursor"},
			},
			Run: (*App).cmdJump, Jump: true,
		},
		{
			ID: "crumb.jump", Title: "Breadcrumbs",
			Bindings: []Binding{{Keys: []string{"g u"}, Args: Args{Step: -1}, Short: "Crumb up, this tab", Title: "Breadcrumbs: up one level, staying in this tab"}},
			Run:      (*App).cmdCrumb, Jump: true, Keep: true,
		},
		{
			ID: "copy.offset", Title: "Copy offset",
			Bindings: []Binding{{Keys: []string{"Y"}}},
			Run:      (*App).cmdCopyOffset,
		},
		{
			ID: "evidence.step", Title: "Next evidence",
			Bindings: []Binding{
				{Keys: []string{"n"}, Args: Args{Step: 1}, Title: "Next evidence"},
				{Keys: []string{"N"}, Args: Args{Step: -1}, Title: "Previous evidence"},
			},
			Run: (*App).cmdEvidenceStep, Jump: true,
		},
		{
			ID: "evidence.section", Title: "Evidence: next section",
			Bindings: []Binding{
				{Keys: []string{"] h"}, Args: Args{Step: 1}, Title: "Evidence: next section heading"},
				{Keys: []string{"[ h"}, Args: Args{Step: -1}, Title: "Evidence: previous section heading"},
			},
			Run: (*App).cmdEvidenceSection,
		},
		{
			ID: "evidence.foldall", Title: "Evidence: fold every section, or unfold them all",
			Bindings: []Binding{{Keys: []string{"g -"}, Short: "Fold all sections"}},
			Run:      (*App).cmdEvidenceFoldAll,
		},
		{
			ID: "match.step", Title: "Next match",
			Bindings: []Binding{
				{Keys: []string{"tab"}, Args: Args{Step: 1}, Title: "Next match of selected evidence"},
				{Keys: []string{"shift+tab"}, Args: Args{Step: -1}, Title: "Previous match of selected evidence"},
			},
			Run: (*App).cmdMatch, Jump: true,
		},
		{
			ID: "pivot.open", Title: "Pivot on evidence",
			Bindings: []Binding{{Keys: []string{"p"}, Title: "Pivot on evidence: corpus samples sharing it"}},
			Run:      (*App).cmdPivot, Jump: true,
		},
		{
			ID: "pivot.pin", Title: "Pivot list: pin it on this key, or let it follow the selection",
			Bindings: []Binding{{Keys: []string{"g N"}, Short: "Pin / unpin the pivot list",
				Title: "Pivot list: pin it on the key it shows, so it stays while other evidence is selected; again, it follows the selection"}},
			Run: (*App).cmdPivotPin, Keep: true,
		},
		{
			ID: "pivot.focus", Title: "Pivot list: give it the keys",
			Bindings: []Binding{{Keys: []string{"ctrl+w p"}, Short: "Pivot list",
				Title: "Pivot list: the keys go to the list of corpus samples in the Inspector pane"}},
			Run: (*App).cmdPivotFocus, Keep: true,
		},
		{
			ID: "sample.open", Title: "Open pivot sample in new tab",
			Bindings: []Binding{{Keys: []string{"O"}, Args: Args{NewTab: true}}},
			Run:      (*App).cmdOpenSample,
		},
		{
			ID: "view.fold", Title: "Fold or unfold section, or tick the row",
			Bindings: []Binding{{Keys: []string{"space"}, Short: "Fold section / tick row",
				Title: "Fold or unfold section; in a sample list or the Common view, tick the row"}},
			Run: (*App).cmdFold,
		},
		{
			ID: "strs.sort", Title: "Sort by the next column (Strings, Pivot)",
			Bindings: []Binding{{Keys: []string{"s"}, Args: Args{Step: 1}}},
			Run:      (*App).cmdSort,
		},
		{
			ID: "strs.reverse", Title: "Strings: reverse the sort",
			Bindings: []Binding{{Keys: []string{"ctrl+w r"}, Short: "Reverse sort"}},
			Run:      (*App).cmdSortReverse,
		},
		{
			ID: "strs.kind", Title: "Strings: kind filter",
			Bindings: []Binding{
				{Keys: []string{"] k"}, Args: Args{Step: 1}, Title: "Strings: next kind filter"},
				{Keys: []string{"[ k"}, Args: Args{Step: -1}, Title: "Strings: previous kind filter"},
			},
			Run: (*App).cmdKind,
		},
		{
			ID: "strs.minlen", Title: "Strings: minimum length",
			Bindings: []Binding{
				{Keys: []string{"+"}, Args: Args{Step: 1}, Title: "Strings: raise minimum length"},
				{Keys: []string{"_"}, Args: Args{Step: -1}, Title: "Strings: lower minimum length"},
			},
			Run: (*App).cmdMinLen,
		},
		{
			ID: "strs.wrap", Title: "Strings: wrap long strings",
			Bindings: []Binding{{Keys: []string{"\\ w", "alt+w"}, Short: "Wrap strings"}},
			Run:      (*App).cmdStrWrap,
		},
		{
			ID: "strs.clear", Title: "Strings: clear the search and every filter",
			Bindings: []Binding{{Keys: []string{"\\ a"}, Short: "Clear search and filters"}},
			Run:      (*App).cmdStrClear,
		},
		{
			ID: "cart.note", Title: "Detection cart: edit the item's note",
			Bindings: []Binding{{Keys: []string{"e"}}},
			Run:      (*App).cmdCartNote,
		},
		{
			ID: "cart.remove", Title: "Detection cart: take the item out, or every marked row",
			Bindings: []Binding{{Keys: []string{"D"}}},
			Run:      (*App).cmdCartRemove,
		},

		{
			ID: "cart.toggle", Title: "Detection cart: add or take out",
			Bindings: []Binding{{Keys: []string{"c"}, Short: "Add to cart, or take out", Title: "Detection cart: add what is under the cursor, or take a cart item out"}},
			Run:      (*App).cmdCartToggle,
		},
		{
			ID: "cart.list", Title: "Show the detection cart",
			Bindings: []Binding{{Keys: []string{"C"}}},
			Run:      (*App).cmdCartList,
		},
		{
			ID: "cart.copy", Title: "Copy as YARA-X",
			Bindings: []Binding{{Keys: []string{"y"}, Title: "Copy as YARA-X: the cart item, string, bytes or feature under the cursor"}},
			Run:      (*App).cmdCartCopy,
		},
		{
			ID: "wizard.open", Title: "Open the rule wizard",
			Bindings: []Binding{{Keys: []string{"W"}, Short: "Rule wizard", Title: "Open the rule wizard over the detection cart"}},
			Run:      (*App).cmdWizardOpen,
		},
		{
			ID: "wizard.template", Title: "Wizard: template",
			Bindings: []Binding{
				{Keys: []string{"] t"}, Args: Args{Step: 1}, Title: "Wizard: next template"},
				{Keys: []string{"[ t"}, Args: Args{Step: -1}, Title: "Wizard: previous template"},
			},
			Run: (*App).cmdWizardTemplate,
		},
		{
			ID: "wizard.slot", Title: "Cart: the item's clause in the rule",
			Bindings: []Binding{
				{Keys: []string{"] c"}, Args: Args{Step: 1}, Title: "Cart: next clause for the item in the rule (N of, must, condition, off)"},
				{Keys: []string{"[ c"}, Args: Args{Step: -1}, Title: "Cart: previous clause for the item in the rule"},
			},
			Run: (*App).cmdWizardSlot,
		},
		{
			ID: "wizard.mod", Title: "Cart: the string's modifier in the rule",
			Bindings: []Binding{
				{Keys: []string{"w w"}, Args: Args{Name: string(wizard.ModASCIIWide)}, Title: "Cart: toggle ascii+wide on the string in the rule"},
				{Keys: []string{"w n"}, Args: Args{Name: string(wizard.ModNocase)}, Title: "Cart: toggle nocase on the string in the rule"},
				{Keys: []string{"w x"}, Args: Args{Name: string(wizard.ModXor)}, Title: "Cart: toggle xor on the string in the rule"},
				{Keys: []string{"w b"}, Args: Args{Name: string(wizard.ModBase64)}, Title: "Cart: toggle base64 on the string in the rule"},
			},
			Run: (*App).cmdWizardMod,
		},
		{
			ID: "wizard.guard", Title: "Wizard: file-type guard",
			Bindings: []Binding{
				{Keys: []string{"] g"}, Args: Args{Step: 1}, Title: "Wizard: next file-type guard"},
				{Keys: []string{"[ g"}, Args: Args{Step: -1}, Title: "Wizard: previous file-type guard"},
			},
			Run: (*App).cmdWizardGuard,
		},
		{
			ID: "wizard.size", Title: "Wizard: filesize bound",
			Bindings: []Binding{
				{Keys: []string{"] f"}, Args: Args{Step: 1}, Title: "Wizard: larger filesize bound"},
				{Keys: []string{"[ f"}, Args: Args{Step: -1}, Title: "Wizard: smaller filesize bound"},
			},
			Run: (*App).cmdWizardSize,
		},
		{
			ID: "wizard.n", Title: "Wizard: N of",
			Bindings: []Binding{
				{Keys: []string{"] n"}, Args: Args{Step: 1}, Title: "Wizard: one more string must match (N of)"},
				{Keys: []string{"[ n"}, Args: Args{Step: -1}, Title: "Wizard: one fewer string must match"},
			},
			Run: (*App).cmdWizardN,
		},
		{
			ID: "wizard.incode", Title: "Wizard: hex in code only (code-pattern)",
			Bindings: []Binding{{Keys: []string{"w c"}}},
			Run:      (*App).cmdWizardInCode,
		},
		{
			ID: "wizard.edit", Title: "Wizard: edit the name, a metadata value, the condition or the goals",
			Bindings: []Binding{{Keys: []string{"i"}, Short: "Edit the field under the cursor"}},
			Run:      (*App).cmdWizardEdit,
		},
		{
			ID: "wizard.save", Title: "Wizard: save as draft",
			Bindings: []Binding{{Keys: []string{"S"}}},
			Run:      (*App).cmdWizardSave,
		},
		{
			ID: "wizard.test", Title: "Wizard: test the rule, or cancel the test",
			Bindings: []Binding{{Keys: []string{"T"}}},
			Run:      (*App).cmdWizardTest,
		},
		{
			ID: "wizard.ref", Title: "Wizard: reference binaries",
			Bindings: []Binding{
				{Keys: []string{"w r"}, Title: "Wizard: add as reference (must match; an FP as no_match; on a reference, remove)"},
				{Keys: []string{"w m"}, Short: "Add as must-not-match", Args: Args{Name: "no_match"}, Title: "Wizard: add the file under the cursor as must-not-match"},
			},
			Run: (*App).cmdWizardRef,
		},
		{
			ID: "wizard.fork", Title: "Wizard: fork the rule into a new A/B variant",
			Bindings: []Binding{{Keys: []string{"w v"}, Short: "Fork into a new A/B variant"}},
			Run:      (*App).cmdWizardFork,
		},
		{
			ID: "wizard.variant", Title: "Wizard: edit another A/B variant",
			Bindings: []Binding{
				{Keys: []string{"] a"}, Args: Args{Step: 1}, Title: "Wizard: next A/B variant"},
				{Keys: []string{"[ a"}, Args: Args{Step: -1}, Title: "Wizard: previous A/B variant"},
			},
			Run: (*App).cmdWizardVariant,
		},
		{
			ID: "wizard.pick", Title: "Wizard: keep the active A/B variant (pick winner; the others go to the rule's history)",
			Bindings: []Binding{{Keys: []string{"w p"}}},
			Run:      (*App).cmdWizardPick,
		},
		{
			ID: "wizard.drop", Title: "Wizard: drop the active A/B variant",
			Bindings: []Binding{{Keys: []string{"w d"}}},
			Run:      (*App).cmdWizardDrop,
		},
		// Publishing and the detection library.
		{
			ID: "wizard.publish", Title: "Wizard: promote the draft: save, test, commit, index (P cancels during its test)",
			Bindings: []Binding{{Keys: []string{"P"}}},
			Run:      (*App).cmdWizardPublish,
		},
		{
			ID: "library.open", Title: "Open the detection library (published rules)",
			Bindings: []Binding{{Keys: []string{"L"}}},
			Run:      (*App).cmdLibraryOpen,
		},
		{
			ID: "rule.show", Title: "Show this rule in Rules (the selected YARA-X match's rule, with its text)",
			Bindings: []Binding{{Keys: []string{"g G"}, Short: "Show the rule in Rules"}},
			Run:      (*App).cmdRuleShow,
		},
		{
			ID: "library.group", Title: "Library: group by rule set, TTP, nothing or folder",
			Bindings: []Binding{
				{Keys: []string{"] l"}, Args: Args{Step: 1}, Title: "Library: next grouping (rule set, TTP, nothing, folder)"},
				{Keys: []string{"[ l"}, Args: Args{Step: -1}, Title: "Library: previous grouping"},
			},
			Run: (*App).cmdLibraryGroup,
		},
		{
			ID: "library.test", Title: "Library: test every published rule (rule test --all), or cancel it",
			Bindings: []Binding{{Keys: []string{"R"}}},
			Run:      (*App).cmdLibraryTest,
		},
		{
			ID: "library.profile", Title: "Library: profile every published rule, each alone over 50 malware and 50 goodware files, or cancel it",
			Bindings: []Binding{{Keys: []string{"B"}, Short: "Time each rule (profile)"}},
			Run:      (*App).cmdLibraryProfile,
		},
		{
			ID: "library.toggle", Title: "Library: disable the rule (it stays saved and matches nothing), or enable it again",
			Bindings: []Binding{{Keys: []string{"U"}, Short: "Disable or enable the rule"}},
			Run:      (*App).cmdLibraryToggle,
		},
		{
			ID: "library.save", Title: "Library: save the rule as its next version, a draft",
			Bindings: []Binding{{Keys: []string{"g w"}, Short: "Save as a new version (draft)"}},
			Run:      (*App).cmdLibrarySave,
		},
		{
			ID: "library.update", Title: "Library: update the published rule, same version number",
			Bindings: []Binding{{Keys: []string{"g W"}, Short: "Update the published version"}},
			Run:      (*App).cmdLibraryUpdate,
		},
		{
			ID: "library.version", Title: "Library: show the rule's other version",
			Bindings: []Binding{{Keys: []string{"g k"}, Short: "Show the other version"}},
			Run:      (*App).cmdLibraryVersion,
		},
		{
			ID: "library.wizard", Title: "Library: open the rule in the wizard",
			Bindings: []Binding{{Keys: []string{"g e"}, Short: "Open the rule in the wizard"}},
			Run:      (*App).cmdLibraryWizard,
		},
		{
			ID: "library.drawer", Title: "Library: make the drawer taller or shorter",
			Bindings: []Binding{
				{Keys: []string{"{"}, Args: Args{Step: 2}, Title: "Library: make the drawer taller", Short: "Taller drawer"},
				{Keys: []string{"}"}, Args: Args{Step: -2}, Title: "Library: make the drawer shorter", Short: "Shorter drawer"},
				{Keys: []string{"g }"}, Title: "Library: put the drawer back to its default height", Short: "Default drawer height"},
			},
			Run: (*App).cmdLibraryDrawer,
		},
		{
			ID: "library.text", Title: "Library: scroll the rule's text in the drawer",
			Bindings: []Binding{
				{Keys: []string{">"}, Args: Args{Rows: 3}, Title: "Library: scroll the rule's text down", Short: "Rule text down"},
				{Keys: []string{"<"}, Args: Args{Rows: -3}, Title: "Library: scroll the rule's text up", Short: "Rule text up"},
			},
			Run: (*App).cmdLibraryText,
		},
		{
			ID: "library.unpublish", Title: "Library: move the published rule back to drafts (g U twice; it stays in the Library as a draft)",
			Bindings: []Binding{{Keys: []string{"g U"}, Short: "Move the rule back to drafts"}},
			Run:      (*App).cmdLibraryUnpublish,
		},
		{
			ID: "library.discard", Title: "Library: discard the draft (g D twice; deletes the draft's files, never a published rule)",
			Bindings: []Binding{{Keys: []string{"g D"}, Short: "Discard the draft"}},
			Run:      (*App).cmdLibraryDiscard,
		},
	}
}

// resizeStep is how many columns a widen/narrow key moves a border.
const resizeStep = 2

// Keymap resolves key presses, including multi-key sequences such as
// "ctrl+w h", to commands. A sequence may not be both bound and a prefix of
// another binding, so no key ever waits on a timeout.
type Keymap struct {
	root    *keyNode
	cur     *keyNode
	pending []string
}

type keyNode struct {
	next  map[string]*keyNode
	bound *KeyAction
}

// KeyAction is what a complete key sequence runs.
type KeyAction struct {
	Seq     string
	Command CommandID
	Args    Args
}

var ErrKeyConflict = errors.New("tui: key binding conflict")

// NewKeymap binds every key of every command in r.
func NewKeymap(r *Registry) (*Keymap, error) {
	k := &Keymap{root: &keyNode{next: map[string]*keyNode{}}}
	k.cur = k.root
	for _, c := range r.All() {
		for _, b := range c.Bindings {
			for _, seq := range b.Keys {
				if err := k.Bind(seq, c.ID, b.Args); err != nil {
					return nil, err
				}
			}
		}
	}
	return k, nil
}

// Bind maps seq to a command. A sequence bound twice, or one that is a
// prefix of another, is ErrKeyConflict.
func (k *Keymap) Bind(seq string, id CommandID, args Args) error {
	toks := strings.Fields(seq)
	if len(toks) == 0 {
		return fmt.Errorf("tui: empty key sequence for %s", id)
	}
	n := k.root
	for i, t := range toks {
		if n.bound != nil {
			return fmt.Errorf("%w: %q extends %q (%s)", ErrKeyConflict, seq, n.bound.Seq, n.bound.Command)
		}
		next := n.next[t]
		if next == nil {
			next = &keyNode{next: map[string]*keyNode{}}
			n.next[t] = next
		}
		n = next
		if i == len(toks)-1 {
			switch {
			case n.bound != nil:
				return fmt.Errorf("%w: %q bound to %s and %s", ErrKeyConflict, seq, n.bound.Command, id)
			case len(n.next) > 0:
				return fmt.Errorf("%w: %q is a prefix of another binding", ErrKeyConflict, seq)
			}
			n.bound = &KeyAction{Seq: strings.Join(toks, " "), Command: id, Args: args}
		}
	}
	return nil
}

// Lookup resolves a whole sequence without touching the pending state.
func (k *Keymap) Lookup(seq string) (KeyAction, bool) {
	n := k.root
	for _, t := range strings.Fields(seq) {
		if n = n.next[t]; n == nil {
			return KeyAction{}, false
		}
	}
	if n.bound == nil {
		return KeyAction{}, false
	}
	return *n.bound, true
}

// Feed advances the pending sequence by one key. It returns the action when
// a sequence completes, consumed=true when the key was part of a sequence
// (complete or not), and consumed=false for a key no binding starts with,
// which the focused view may handle. Esc, or a key that breaks a pending
// sequence, cancels it.
func (k *Keymap) Feed(key string) (act KeyAction, ok, consumed bool) {
	wasPending := len(k.pending) > 0
	if wasPending && key == "esc" {
		k.Reset()
		return KeyAction{}, false, true
	}
	n := k.cur.next[key]
	if n == nil {
		k.Reset()
		return KeyAction{}, false, wasPending
	}
	if n.bound != nil {
		k.Reset()
		return *n.bound, true, true
	}
	k.cur = n
	k.pending = append(k.pending, key)
	return KeyAction{}, false, true
}

// Continuation is one key that may follow the pending sequence.
type Continuation struct {
	Key string
	// Action is what the key completes; nil when it only extends the
	// prefix.
	Action *KeyAction
}

// Continuations lists the keys that may follow the pending sequence, in
// no particular order; nil when nothing is pending.
func (k *Keymap) Continuations() []Continuation {
	if len(k.pending) == 0 {
		return nil
	}
	out := make([]Continuation, 0, len(k.cur.next))
	for key, n := range k.cur.next {
		out = append(out, Continuation{Key: key, Action: n.bound})
	}
	return out
}

// Pending is the incomplete sequence typed so far, for the status bar.
func (k *Keymap) Pending() string { return strings.Join(k.pending, " ") }

// Reset abandons a pending sequence.
func (k *Keymap) Reset() {
	k.cur = k.root
	k.pending = k.pending[:0]
}
