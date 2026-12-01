package tui

import (
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/publish"
	"staticbench/internal/queue/qrow"
	"staticbench/internal/termsafe"
	"staticbench/internal/theme"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	qview "staticbench/internal/tui/views/queue"
	"staticbench/internal/tui/views/strs"
	"staticbench/internal/wizard"
)

// Context menus: right-click, Shift-F10 or
// "g m" opens a menu built for the object under the pointer or cursor.
// Every menu has the same layout: the object's own actions
// on the left, and on the right the same three groups in the same rows,
// Go, Rule and Panel. Every item is a registered command run with the
// same Args a key would use, and shows that key, so the menu teaches the
// keybindings. An item that cannot run now is drawn dim, and the line
// under the columns says why; an item that never applies to this kind of
// view is left out. Esc or a click outside closes it.

// Menu groups, in the order of the flat item list: the object's actions
// (the left column), then the right column's four.
const (
	groupObject = iota
	groupGo
	groupCompare
	groupRule
	groupPanel
	menuGroups
)

var groupHeads = [menuGroups]string{groupGo: "GO", groupCompare: "COMPARE", groupRule: "RULE", groupPanel: "PANEL"}

// menuSpec is one menu item.
type menuSpec struct {
	Title   string
	Command CommandID
	Args    Args // Panel is filled in with the menu's panel
	Key     string
	Group   int // fixed items only; an object's items are groupObject
	// Show leaves the item out when false: it never applies to this kind
	// of view or row (no "Hide via profile" outside a profiled list), or
	// it is the other half of a pair ("Add to cart" / "Remove from cart").
	// Nil always shows.
	Show func(a *App, panel layout.ID) bool
	// Can is a check of this item's own, after the command's (App.Can):
	// what depends on the object, not on the command. False greys the
	// item, with the reason.
	Can func(a *App, panel layout.ID) (bool, string)
	// Panel picks the panel the command acts on; nil: the menu's.
	Panel func(a *App) layout.ID
}

// menuTable lists each object's items, in menu order. TestCommandParity
// counts a command listed here as reachable by mouse.
var menuTable = map[views.Object][]menuSpec{
	views.ObjBytes: {
		{Title: "Add to cart", Command: "cart.toggle", Key: "c", Show: notInCart},
		{Title: "Remove from cart", Command: "cart.toggle", Key: "c", Show: inCartHere},
		{Title: "Copy as YARA-X", Command: "cart.copy", Key: "y"},
		{Title: "Copy offset", Command: "copy.offset", Key: "Y"},
		// Shown on a byte a rule matches, and titled with the rules' names
		// (matchHereTitle): high in the menu, as it is what an underline asks.
		{Title: "Matches here", Command: "match.here", Key: "g I", Show: hasRulesHere},
		{Title: "Start or clear a selection", Command: "sel.range", Key: "v"},
		{Title: "Open as derived buffer", Command: "derive.open", Key: "X"},
		{Title: "Decode base64", Command: "transform.base64", Key: "g ^"},
		{Title: "Transform… (recipe editor)", Command: "recipe.edit", Key: "g X"},
		{Title: "Apply a saved recipe…", Command: "recipe.apply", Key: "g R"},
		{Title: "Apply the last recipe again", Command: "recipe.again", Key: "g .", Show: hasLastRecipe},
		{Title: "XOR brute force…", Command: "xor.brute", Key: "g B"},
		{Title: "Scan for XOR-encoded PEs", Command: "xor.scan", Key: "g Z"},
		{Title: "Carve the object here", Command: "carve.open", Key: "g K", Show: carvedHere},
		{Title: "Next changed range", Command: "diff.step", Args: Args{Step: 1}, Key: "] d", Show: hasDiff},
		{Title: "Previous changed range", Command: "diff.step", Args: Args{Step: -1}, Key: "[ d", Show: hasDiff},
		{Title: "Next carved object", Command: "carve.step", Args: Args{Step: 1}, Key: "] e", Show: hasCarved},
		{Title: "Previous carved object", Command: "carve.step", Args: Args{Step: -1}, Key: "[ e", Show: hasCarved},
		{Title: "Expand archive", Command: "carve.expand", Key: "g E", Show: archiveHere},
		{Title: "Set archive password…", Command: "carve.password", Key: "g P", Show: lockedArchiveHere},
		{Title: "Go to source in parent (leaves this tab)", Command: "derive.source", Key: "g p", Show: isDerivedTab},
		{Title: "Up one crumb (stays in this tab)", Command: "crumb.jump", Args: Args{Step: -1}, Key: "g u", Show: isDerivedTab},
		{Title: "Scan this derived buffer", Command: "derive.scan", Key: "g S", Show: unscannedTab},
		{Title: "Disassemble selection", Command: "dis.range", Key: "g d"},
		{Title: "Read as next architecture", Command: "dis.arch", Args: Args{Step: 1}, Key: "A", Show: noNativeParse},
		{Title: "Disassemble function", Command: "dis.func", Key: "g F"},
		{Title: "List xrefs to here", Command: "xref.list", Key: "g x"},
		{Title: "Add as masked hex", Command: "code.cart", Key: "g C"},
		{Title: "Add function neighborhood to cart", Command: "hood.cart", Key: "g n"},
		{Title: "Next region", Command: "region.step", Args: Args{Step: 1}, Key: "] r"},
		{Title: "Previous region", Command: "region.step", Args: Args{Step: -1}, Key: "[ r"},
		{Title: "Next match of selected evidence", Command: "match.step", Args: Args{Step: 1}, Key: "tab"},
		{Title: "Previous match", Command: "match.step", Args: Args{Step: -1}, Key: "shift+tab"},
		{Title: "Ask the LLM…", Command: "agent.ask", Key: "Q"},
		{Title: "Ask the LLM a question…", Command: "agent.ask", Args: Args{Name: "question"}, Key: "q q"},
	},
	views.ObjEvidence: {
		{Title: "Jump to first match", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter", Can: canJumpMatch},
		{Title: "Next match", Command: "match.step", Args: Args{Step: 1}, Key: "tab"},
		{Title: "Previous match", Command: "match.step", Args: Args{Step: -1}, Key: "shift+tab"},
		{Title: "Show this rule in Rules", Command: "rule.show", Key: "g G", Show: yaraRowHere},
		{Title: "Disassemble function", Command: "dis.func", Key: "g F", Can: canFuncEvidence},
		{Title: "Pivot ∩ (also carrying this)", Command: "pivot.compose", Args: Args{Name: "and"}, Key: "&", Show: hasPivot, Can: canPivotHere},
		{Title: "Pivot ∪ (add those carrying this)", Command: "pivot.compose", Args: Args{Name: "or"}, Key: "|", Show: hasPivot, Can: canPivotHere},
		// With rows marked, these act on all of them.
		{Title: "Add every marked row to the cart", Command: "cart.toggle", Key: "c", Show: hasMarks},
		{Title: "Take the marked rows out of the cart", Command: "cart.remove", Key: "D", Show: anyMarkedInCart},
		{Title: "Copy the marked rows", Command: "copy.line", Key: "K", Show: hasMarks},
		{Title: "Copy the marked rows as YARA-X", Command: "cart.copy", Key: "y", Show: hasMarks},
		{Title: "Unmark every row", Command: "marks.clear", Key: "g V", Show: hasMarks},
		{Title: "Add to cart", Command: "cart.toggle", Key: "c", Show: every2(noMarks, every2(notInCart, notRuleRow))},
		{Title: "Remove from cart", Command: "cart.toggle", Key: "c", Show: every2(noMarks, inCartHere)},
		{Title: "Copy as YARA-X", Command: "cart.copy", Key: "y", Show: noMarks},
		{Title: "Copy the whole value", Command: "copy.value", Key: "I"},
		{Title: "Mark this row (shift+click: a run)", Command: "view.fold", Key: "space", Show: marksHere},
		{Title: "Mark the section's rows", Command: "select.all", Key: "a", Show: marksHere},
		{Title: "Next evidence", Command: "evidence.step", Args: Args{Step: 1}, Key: "n"},
		{Title: "Previous evidence", Command: "evidence.step", Args: Args{Step: -1}, Key: "N"},
		{Title: "Fold section", Command: "view.fold", Key: "space", Show: every2(isFolder, func(a *App, id layout.ID) bool { return !marksHere(a, id) })},
		{Title: "Next section", Command: "evidence.section", Args: Args{Step: 1}, Key: "] h", Show: isEvidencePanel},
		{Title: "Fold or unfold all sections", Command: "evidence.foldall", Key: "g -", Show: isEvidencePanel},
		{Title: "Search this panel (type to find)…", Command: "view.filter", Key: "/", Show: isEvidencePanel},
		{Title: "Hide via profile", Command: "profile.hide", Key: "g h", Show: isEvidencePanel},
		{Title: "Ask the LLM…", Command: "agent.ask", Key: "Q"},
		{Title: "Ask the LLM a question…", Command: "agent.ask", Args: Args{Name: "question"}, Key: "q q"},
	},
	views.ObjString: {
		// With rows marked, the first items act on all of them.
		{Title: "Add every marked string to the cart", Command: "cart.toggle", Key: "c", Show: hasMarks},
		{Title: "Take the marked strings out of the cart", Command: "cart.remove", Key: "D", Show: anyMarkedInCart},
		{Title: "Copy the marked strings", Command: "copy.line", Key: "K", Show: hasMarks},
		{Title: "Copy the marked strings as YARA-X", Command: "cart.copy", Key: "y", Show: hasMarks},
		{Title: "Mutations of the marked strings into a rule…", Command: "strings.mutate", Key: "M", Show: hasMarks},
		{Title: "Unmark every row", Command: "marks.clear", Key: "g V", Show: hasMarks},
		{Title: "Add to cart", Command: "cart.toggle", Key: "c", Show: every2(noMarks, notInCart)},
		{Title: "Remove from cart", Command: "cart.toggle", Key: "c", Show: every2(noMarks, inCartHere)},
		{Title: "Copy as YARA-X", Command: "cart.copy", Key: "y", Show: noMarks},
		{Title: "Copy the whole string", Command: "copy.value", Key: "I", Show: noMarks},
		{Title: "Mutations of this string into a rule…", Command: "strings.mutate", Key: "M", Show: noMarks},
		{Title: "Decode base64", Command: "transform.base64", Key: "g ^", Show: every2(noMarks, isLocator)},
		{Title: "Mark this row (and more: space, shift+click, drag)", Command: "view.fold", Key: "space", Show: isKeyMarker},
		{Title: "Mark every row shown", Command: "select.all", Key: "a", Show: isKeyMarker},
		{Title: "Jump to bytes", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter", Can: canJumpMatch},
		{Title: "Next occurrence", Command: "match.step", Args: Args{Step: 1}, Key: "tab"},
		{Title: "Previous occurrence", Command: "match.step", Args: Args{Step: -1}, Key: "shift+tab"},
		{Title: "Disassemble function", Command: "dis.func", Key: "g F", Show: isLocator},
		{Title: "List xrefs to here", Command: "xref.list", Key: "g x", Show: isLocator},
		{Title: "Copy offset", Command: "copy.offset", Key: "Y", Show: isLocator},
		{Title: "Run FLOSS on this file again", Command: "strings.floss", Key: "ctrl+w f", Show: isLister},
		{Title: "Sort by the next column", Command: "strs.sort", Args: Args{Step: 1}, Key: "s", Show: isLister},
		{Title: "Reverse sort", Command: "strs.reverse", Key: "ctrl+w r", Show: isLister},
		{Title: "Next evidence", Command: "evidence.step", Args: Args{Step: 1}, Key: "n"},
		{Title: "Ask the LLM…", Command: "agent.ask", Key: "Q"},
		{Title: "Ask the LLM a question…", Command: "agent.ask", Args: Args{Name: "question"}, Key: "q q"},
	},
	views.ObjFold: {
		{Title: "Fold or unfold", Command: "view.fold", Key: "space"},
		{Title: "Next section", Command: "evidence.section", Args: Args{Step: 1}, Key: "] h", Show: isEvidencePanel},
		{Title: "Previous section", Command: "evidence.section", Args: Args{Step: -1}, Key: "[ h", Show: isEvidencePanel},
		{Title: "Fold or unfold all sections", Command: "evidence.foldall", Key: "g -", Show: isEvidencePanel},
		{Title: "Search this panel (type to find)…", Command: "view.filter", Key: "/", Show: isEvidencePanel},
		{Title: "Next evidence", Command: "evidence.step", Args: Args{Step: 1}, Key: "n", Show: isEvidencePanel},
		{Title: "This section: show or hide what its profile hides", Command: "evidence.reveal", Key: "H", Show: isEvidencePanel},
	},
	views.ObjNode: {
		{Title: "Jump to bytes", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Add to cart", Command: "cart.toggle", Key: "c", Show: notInCart},
		{Title: "Remove from cart", Command: "cart.toggle", Key: "c", Show: inCartHere},
		{Title: "Copy as YARA-X", Command: "cart.copy", Key: "y"},
		{Title: "Copy offset", Command: "copy.offset", Key: "Y"},
		{Title: "Copy the row's whole text", Command: "copy.value", Key: "I"},
		{Title: "Open as derived buffer", Command: "derive.open", Key: "X"},
		{Title: "Carve the object here", Command: "carve.open", Key: "g K", Show: carvedHere},
		{Title: "Decode base64", Command: "transform.base64", Key: "g ^"},
		{Title: "Transform… (recipe editor)", Command: "recipe.edit", Key: "g X"},
		{Title: "Apply a saved recipe…", Command: "recipe.apply", Key: "g R"},
		{Title: "Apply the last recipe again", Command: "recipe.again", Key: "g .", Show: hasLastRecipe},
		{Title: "XOR brute force…", Command: "xor.brute", Key: "g B"},
		{Title: "Disassemble", Command: "dis.range", Key: "g d"},
		{Title: "Disassemble function", Command: "dis.func", Key: "g F"},
		{Title: "Ask the LLM…", Command: "agent.ask", Key: "Q"},
		{Title: "Ask the LLM a question…", Command: "agent.ask", Args: Args{Name: "question"}, Key: "q q"},
	},
	// An instruction in the Dis tab.
	// A row of the function view's uses list.
	views.ObjUse: {
		{Title: "Go to the instruction that uses it", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Next string the code uses", Command: "dis.use", Args: Args{Step: 1}, Key: "] u"},
		{Title: "Next rare string the code uses", Command: "dis.use", Args: Args{Step: 1, Name: "rare"}, Key: "] U"},
		{Title: "List every use, or the first few", Command: "view.fold", Key: "space"},
		{Title: "Ask the LLM…", Command: "agent.ask", Key: "Q"},
		{Title: "Ask the LLM a question…", Command: "agent.ask", Args: Args{Name: "question"}, Key: "q q"},
	},
	views.ObjInst: {
		{Title: "Jump to bytes", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Follow branch target", Command: "dis.follow", Key: "g b"},
		{Title: "Next string the code uses", Command: "dis.use", Args: Args{Step: 1}, Key: "] u"},
		{Title: "Previous string the code uses", Command: "dis.use", Args: Args{Step: -1}, Key: "[ u"},
		{Title: "Next rare string the code uses", Command: "dis.use", Args: Args{Step: 1, Name: "rare"}, Key: "] U"},
		{Title: "Disassemble from here", Command: "dis.range", Key: "g d"},
		{Title: "Disassemble function", Command: "dis.func", Key: "g F"},
		{Title: "List xrefs to here", Command: "xref.list", Key: "g x"},
		{Title: "Mark or unmark block", Command: "code.mark", Key: "g v"},
		{Title: "Find this code elsewhere", Command: "code.find", Key: "g c"},
		{Title: "Add as masked hex", Command: "code.cart", Key: "g C", Can: canInFunction},
		{Title: "Copy masked code rule", Command: "code.copy", Key: "g y"},
		{Title: "Next masking level", Command: "code.mask", Args: Args{Step: 1}, Key: "] m"},
		{Title: "Add neighborhood to cart", Command: "hood.cart", Key: "g n"},
		{Title: "Copy offset", Command: "copy.offset", Key: "Y"},
		{Title: "Ask the LLM…", Command: "agent.ask", Key: "Q"},
		{Title: "Ask the LLM a question…", Command: "agent.ask", Args: Args{Name: "question"}, Key: "q q"},
	},
	// A function in the interesting-functions list.
	views.ObjFunc: {
		{Title: "Disassemble function", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Add neighborhood to cart", Command: "hood.cart", Key: "g n"},
		{Title: "Cycle sort", Command: "strs.sort", Args: Args{Step: 1}, Key: "s"},
		{Title: "Show or collapse boilerplate", Command: "code.boiler", Key: "g z"},
		{Title: "Ask the LLM…", Command: "agent.ask", Key: "Q"},
		{Title: "Ask the LLM a question…", Command: "agent.ask", Args: Args{Name: "question"}, Key: "q q"},
	},
	// A carved object, archive member or XOR candidate in the Structure
	// view.
	views.ObjCarved: {
		{Title: "Open as derived buffer", Command: "derive.open", Key: "X"},
		{Title: "Jump to bytes", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Expand archive", Command: "carve.expand", Key: "g E", Show: archiveHere},
		{Title: "Set archive password…", Command: "carve.password", Key: "g P", Show: lockedArchiveHere},
		{Title: "Fold or unfold", Command: "view.fold", Key: "space", Show: archiveHere},
		{Title: "Add to cart", Command: "cart.toggle", Key: "c", Show: notInCart},
		{Title: "Remove from cart", Command: "cart.toggle", Key: "c", Show: inCartHere},
		{Title: "Copy offset", Command: "copy.offset", Key: "Y"},
		{Title: "Transform… (recipe editor)", Command: "recipe.edit", Key: "g X"},
		{Title: "XOR brute force…", Command: "xor.brute", Key: "g B"},
		{Title: "Ask the LLM…", Command: "agent.ask", Key: "Q"},
		{Title: "Ask the LLM a question…", Command: "agent.ask", Args: Args{Name: "question"}, Key: "q q"},
	},
	// A derived buffer's group or evidence row in the Evidence panel.
	views.ObjDerived: {
		{Title: "Open in the derived buffer", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Go to source span", Command: "derive.source", Key: "g p"},
		{Title: "Ask the LLM…", Command: "agent.ask", Key: "Q"},
		{Title: "Ask the LLM a question…", Command: "agent.ask", Args: Args{Name: "question"}, Key: "q q"},
	},
	// An xref row in the Inspector.
	views.ObjXref: {
		{Title: "Open referencing function", Command: "xref.open", Key: "g r"},
	},
	views.ObjSample: {
		{Title: "Open", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Open in new tab", Command: "sample.open", Args: Args{NewTab: true}, Key: "O"},
		{Title: "Copy hash", Command: "copy.offset", Key: "Y"},
		{Title: "Cycle sort", Command: "strs.sort", Args: Args{Step: 1}, Key: "s", Show: isSorter},
		{Title: "Select for commonality (and more: shift+click, drag)", Command: "view.fold", Key: "space", Show: unpickedHere},
		{Title: "Take out of the selection", Command: "view.fold", Key: "space", Show: pickedHere},
		{Title: "Select every row", Command: "select.all", Key: "a", Show: isRowPicker},
		{Title: "Select the open tabs' samples", Command: "select.tabs", Key: "g A", Show: isRowPicker},
		{Title: "All / malware / goodware", Command: "pivot.split", Args: Args{Step: 1}, Key: "t", Show: isRowPicker},
		{Title: "Pin the list / follow the selection", Command: "pivot.pin", Key: "g N", Show: isRowPicker},
		{Title: "New rule from this code", Command: "code.label", Key: "g L", Show: isCodePivot},
		{Title: "Copy masked code rule", Command: "code.copy", Key: "g y", Show: isCodePivot},
	},
	// A row of the Common view.
	views.ObjCommon: {
		{Title: "Add to cart", Command: "cart.toggle", Key: "c"},
		{Title: "Mark or unmark (and more: shift+click, drag)", Command: "view.fold", Key: "space"},
		{Title: "Mark every row", Command: "select.all", Key: "a"},
		{Title: "Go to it in this sample", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Copy as YARA-X", Command: "cart.copy", Key: "y"},
		{Title: "Select the open tabs' samples", Command: "select.tabs", Key: "g A"},
	},
	views.ObjDiff: {
		{Title: "Go to it in this sample", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Fold or unfold", Command: "view.fold", Key: "space"},
		{Title: "Next changed range", Command: "diff.step", Args: Args{Step: 1}, Key: "] d"},
		{Title: "Previous changed range", Command: "diff.step", Args: Args{Step: -1}, Key: "[ d"},
		{Title: "Show or hide changed ranges in Hex", Command: "diff.open", Key: "d"},
		{Title: "All / A only / B only / both / changed", Command: "pivot.split", Args: Args{Step: 1}, Key: "t"},
		{Title: "Add to cart", Command: "cart.toggle", Key: "c"},
		{Title: "Copy offset", Command: "copy.offset", Key: "Y"},
		{Title: "Open the other sample in a new tab", Command: "sample.open", Args: Args{NewTab: true}, Key: "O"},
	},
	views.ObjMatch: {
		{Title: "Go to this match", Command: "match.step", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Show this rule in Rules", Command: "rule.show", Key: "g G", Show: yaraRowHere},
		{Title: "Disassemble function", Command: "dis.func", Key: "g F"},
		{Title: "List xrefs to here", Command: "xref.list", Key: "g x"},
		{Title: "Add to cart", Command: "cart.toggle", Key: "c", Show: every2(notInCart, notRuleRow)},
		{Title: "Remove from cart", Command: "cart.toggle", Key: "c", Show: inCartHere},
		{Title: "Copy as YARA-X", Command: "cart.copy", Key: "y"},
		{Title: "Next match", Command: "match.step", Args: Args{Step: 1}, Key: "tab"},
		{Title: "Previous match", Command: "match.step", Args: Args{Step: -1}, Key: "shift+tab"},
		{Title: "Copy offset", Command: "copy.offset", Key: "Y"},
	},
	// A cart item.
	views.ObjCartItem: {
		{Title: "Jump to target", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Copy as YARA-X", Command: "cart.copy", Key: "y"},
		{Title: "Edit note…", Command: "cart.note", Key: "e"},
		{Title: "Add to the rule shown (the marked items, or this one)", Command: "cart.add", Key: "w a"},
		{Title: "Mark or unmark", Command: "view.fold", Key: "space"},
		{Title: "Unmark every item", Command: "sel.range", Key: "v", Show: cartHasMarks},
		// The item in the rule in progress (the
		// Cart is where an item is put in the rule or left out of it).
		{Title: "Leave out of the rule", Command: "wizard.off", Key: "w o", Show: wizItemIn},
		{Title: "Use only this item in the rule", Command: "wizard.only", Key: "w O", Show: wizItemUsable},
		{Title: "Next clause in the rule", Command: "wizard.slot", Args: Args{Step: 1}, Key: "] c", Show: wizItemUsable},
		{Title: "Previous clause in the rule", Command: "wizard.slot", Args: Args{Step: -1}, Key: "[ c", Show: wizItemUsable},
		{Title: "Toggle ascii+wide", Command: "wizard.mod", Args: Args{Name: string(wizard.ModASCIIWide)}, Key: "w w", Show: wizTunableHere},
		{Title: "Toggle nocase", Command: "wizard.mod", Args: Args{Name: string(wizard.ModNocase)}, Key: "w n", Show: wizTunableHere},
		{Title: "Toggle xor", Command: "wizard.mod", Args: Args{Name: string(wizard.ModXor)}, Key: "w x", Show: wizTunableHere},
		{Title: "Toggle base64", Command: "wizard.mod", Args: Args{Name: string(wizard.ModBase64)}, Key: "w b", Show: wizTunableHere},
		{Title: "Remove from cart", Command: "cart.remove", Key: "D"},
		{Title: "Clear the cart (ctrl+z undoes it)", Command: "cart.clear", Key: "w C"},
	},
	// The rule wizard: the rule, a metadata row.
	views.ObjWizRule: {
		{Title: "Type in the rule text", Command: "wizard.text", Key: "w e"},
		{Title: "Back to the generated rule", Command: "wizard.unhand", Key: "w E"},
		{Title: "Clear the rule text (ctrl+z puts it back)", Command: "rule.clear", Key: "w X"},
		{Title: "Next template", Command: "wizard.template", Args: Args{Step: 1}, Key: "] t"},
		{Title: "Previous template", Command: "wizard.template", Args: Args{Step: -1}, Key: "[ t"},
		{Title: "Next file-type guard", Command: "wizard.guard", Args: Args{Step: 1}, Key: "] g"},
		{Title: "Larger filesize bound", Command: "wizard.size", Args: Args{Step: 1}, Key: "] f"},
		{Title: "Smaller filesize bound", Command: "wizard.size", Args: Args{Step: -1}, Key: "[ f"},
		{Title: "One more string must match", Command: "wizard.n", Args: Args{Step: 1}, Key: "] n"},
		{Title: "One fewer string must match", Command: "wizard.n", Args: Args{Step: -1}, Key: "[ n"},
		{Title: "Hex in code only", Command: "wizard.incode", Key: "w c"},
		{Title: "Type in the rule here (name, metadata, condition)", Command: "wizard.edit", Key: "i"},
		{Title: "Show or hide the tuning", Command: "view.fold", Key: "space", Show: wizTuneRowHere},
		{Title: "Copy the rule", Command: "cart.copy", Key: "y"},
		{Title: "Test the rule", Command: "wizard.test", Key: "T"},
		{Title: "Fork an A/B variant", Command: "wizard.fork", Key: "w v"},
		{Title: "Save as draft", Command: "wizard.save", Key: "S"},
		{Title: "Publish to prod (save, test, commit, index)", Command: "wizard.publish", Key: "P"},
	},
	// The detection library: a published rule, the header.
	views.ObjLibEntry: {
		{Title: "Edit the rule (type in the drawer)", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Save as a new version (a draft)", Command: "library.save", Key: "g w"},
		{Title: "Update the published version", Command: "library.update", Key: "g W", Show: libNotDraft},
		{Title: "Test this rule's text", Command: "wizard.test", Key: "T"},
		{Title: "Publish the draft", Command: "wizard.publish", Key: "P", Show: libDraftHere},
		{Title: "Show the other version", Command: "library.version", Key: "g k", Show: libPendingHere},
		{Title: "Work on a copy (hit lists, A/B)", Command: "library.wizard", Key: "g e"},
		{Title: "Open its reference sample", Command: "sample.open", Args: Args{NewTab: true}, Key: "O", Can: canLibRef},
		{Title: "Pivot on the rule", Command: "pivot.open", Key: "p", Show: libEntryHere},
		{Title: "Test every published rule", Command: "library.test", Key: "R"},
		{Title: "Time each published rule (profile)", Command: "library.profile", Key: "B"},
		{Title: "Import rules from a file or folder…", Command: "library.import", Key: "g J"},
		{Title: "Filter the rules (type to narrow)…", Command: "view.filter", Key: "/"},
		{Title: "Sort the rules: next order", Command: "strs.sort", Args: Args{Step: 1}, Key: "s"},
		{Title: "Next grouping", Command: "library.group", Args: Args{Step: 1}, Key: "] l"},
		{Title: "Disable (stays saved, matches nothing)", Command: "library.toggle", Key: "U", Show: libWhere(publish.Published)},
		{Title: "Enable (match again)", Command: "library.toggle", Key: "U", Show: libWhere(publish.Off)},
		{Title: "Move back to drafts…", Command: "library.unpublish", Key: "g U", Show: libWhere(publish.Published)},
		{Title: "Discard this draft…", Command: "library.discard", Key: "g D", Show: libDraftHere},
		{Title: "Scroll the rule's text down", Command: "library.text", Args: Args{Rows: 3}, Key: ">", Show: libTextLong},
		{Title: "Scroll the rule's text up", Command: "library.text", Args: Args{Rows: -3}, Key: "<", Show: libTextLong},
		{Title: "Make the drawer taller", Command: "library.drawer", Args: Args{Step: 2}, Key: "{"},
		{Title: "Make the drawer shorter", Command: "library.drawer", Args: Args{Step: -2}, Key: "}"},
		{Title: "Drawer back to its default height", Command: "library.drawer", Key: "g }", Show: libDrawerResized},
	},
	views.ObjLibrary: {
		{Title: "Filter the rules (type to narrow)…", Command: "view.filter", Key: "/"},
		{Title: "Sort the rules: next order", Command: "strs.sort", Args: Args{Step: 1}, Key: "s"},
		{Title: "Next grouping", Command: "library.group", Args: Args{Step: 1}, Key: "] l"},
		{Title: "Previous grouping", Command: "library.group", Args: Args{Step: -1}, Key: "[ l"},
		{Title: "Test every published rule", Command: "library.test", Key: "R"},
		{Title: "Time each published rule (profile)", Command: "library.profile", Key: "B"},
		{Title: "Import rules from a file or folder…", Command: "library.import", Key: "g J"},
		{Title: "Reload the library", Command: "library.open", Key: "L"},
		{Title: "New rule (blank, no sample)", Command: "rule.new", Key: "ctrl+n"},
		{Title: "New rule from mutations…", Command: "rule.mutate", Key: "w M"},
	},
	// The rules in progress.
	views.ObjWizRules: {
		{Title: "Work in this rule (the keys to the drawer)", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Type in the rule text", Command: "wizard.text", Key: "i"},
		{Title: "Test the rule", Command: "wizard.test", Key: "T"},
		{Title: "Save as draft", Command: "wizard.save", Key: "S"},
		{Title: "Publish to prod (save, test, commit, index)", Command: "wizard.publish", Key: "P"},
		{Title: "Next rule in progress", Command: "wizard.rule", Args: Args{Step: 1}, Key: "] R"},
		{Title: "Previous rule in progress", Command: "wizard.rule", Args: Args{Step: -1}, Key: "[ R"},
		{Title: "New rule (blank, no sample)", Command: "rule.new", Key: "ctrl+n"},
		{Title: "Close this rule", Command: "wizard.close", Key: "w q"},
		{Title: "Filter the rules (type to narrow)…", Command: "view.filter", Key: "/"},
		{Title: "Make the drawer taller", Command: "library.drawer", Args: Args{Step: 2}, Key: "{"},
		{Title: "Make the drawer shorter", Command: "library.drawer", Args: Args{Step: -2}, Key: "}"},
		{Title: "Drawer back to its default height", Command: "library.drawer", Key: "g }", Show: libDrawerResized},
	},
	// The wizard's A/B variants.
	views.ObjWizVariant: {
		{Title: "Fork an A/B variant", Command: "wizard.fork", Key: "w v"},
		{Title: "Next variant", Command: "wizard.variant", Args: Args{Step: 1}, Key: "] a"},
		{Title: "Previous variant", Command: "wizard.variant", Args: Args{Step: -1}, Key: "[ a"},
		{Title: "Test every variant in one pass", Command: "wizard.test", Key: "T"},
		{Title: "Keep this variant (pick winner)", Command: "wizard.pick", Key: "w p"},
		{Title: "Drop this variant", Command: "wizard.drop", Key: "w d"},
	},
	// The wizard's test half: a reference, a TP or FP file,
	// a near-miss, a metric.
	views.ObjWizTest: {
		{Title: "Run or cancel the test", Command: "wizard.test", Key: "T"},
		{Title: "Open the sample", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter", Show: wizHitHere},
		{Title: "Open the sample in a new tab", Command: "sample.open", Args: Args{NewTab: true}, Key: "O", Show: wizHitHere},
		{Title: "Add as reference (must match)", Command: "wizard.ref", Args: Args{Name: "match"}, Key: "w r", Show: wizAddableHere},
		{Title: "Add as must-not-match", Command: "wizard.ref", Args: Args{Name: "no_match"}, Key: "w m", Show: wizAddableHere},
		{Title: "Remove the reference", Command: "wizard.ref", Args: Args{Name: "remove"}, Key: "w r", Show: wizRefHere},
		{Title: "Add the near-misses to the selection", Command: "wizard.widen", Key: "w +", Show: wizOverfitHere},
		{Title: "Leave out the build conditions", Command: "wizard.loosen", Key: "w l", Show: wizBuildHere},
		{Title: "Edit the goals…", Command: "wizard.edit", Args: Args{Name: "goals"}, Key: "i"},
		{Title: "Save as draft", Command: "wizard.save", Key: "S"},
	},
	views.ObjWizMeta: {
		{Title: "Edit…", Command: "wizard.edit", Key: "i"},
		{Title: "Copy the rule", Command: "cart.copy", Key: "y"},
		{Title: "Save as draft", Command: "wizard.save", Key: "S"},
	},

	// A row of a plugin's view.
	views.ObjPlugin: {
		{Title: "Do what this row does", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Copy the offset it names", Command: "copy.offset", Key: "Y", Can: pluginRowBytes},
		{Title: "Ask the plugin to draw again", Command: "plugin.refresh", Key: "g H"},
		{Title: "Next plugin view", Command: "plugin.view", Args: Args{Step: 1}, Key: "g Y"},
	},
	// A row of the Settings view.
	views.ObjAgent: {
		{Title: "Do what the row or button says", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Send the waiting turn", Command: "agent.send", Key: "q s"},
		{Title: "Cancel or stop the turn", Command: "agent.stop", Key: "q x"},
		{Title: "Add the hypothesis to the cart", Command: "cart.toggle", Key: "c"},
		{Title: "Challenge the hypothesis…", Command: "agent.rule", Args: Args{Name: "challenge"}, Key: "q c"},
		{Title: "Reject the hypothesis", Command: "agent.rule", Args: Args{Name: "reject"}, Key: "q r"},
		{Title: "Accept the hypothesis", Command: "agent.rule", Args: Args{Name: "accept"}, Key: "q a"},
		{Title: "Follow up…", Command: "agent.followup", Key: "q f"},
		{Title: "Keep the answer, or stop keeping it", Command: "agent.keep", Key: "q k"},
		{Title: "Make a YARA-X rule from the answer", Command: "agent.yara", Key: "q Y"},
		{Title: "Ask again (past the replay cache)", Command: "agent.again", Key: "q g"},
		{Title: "Use the fragment, recipe or drafted rule", Command: "agent.use", Key: "q w"},
		{Title: "Next thread", Command: "agent.thread", Args: Args{Step: 1}, Key: "] q"},
		{Title: "Previous thread", Command: "agent.thread", Args: Args{Step: -1}, Key: "[ q"},
	},
	// A row of the Status page: a step, a count, a group.
	views.ObjStatus: {
		{Title: "List what it counts, or say why", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Fold or unfold the group", Command: "view.fold", Key: "space"},
		{Title: "Copy the row (a program's command line)", Command: "copy.line", Key: "K"},
		{Title: "Run the step again", Command: "status.rerun", Key: "ctrl+w u"},
		{Title: "Run FLOSS on this file again", Command: "strings.floss", Key: "ctrl+w f"},
		{Title: "Show the Status page", Command: "status.page", Key: "u"},
	},
	// The Queue page: a file of the queued folder.
	views.ObjQueue: {
		{Title: "Open the file in a tab", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter", Can: queueRowOpens},
		{Title: "Show the Queue page", Command: "queue.open", Key: "b"},
		{Title: "Open folder… (queue another)", Command: "queue.folder", Key: "ctrl+w o"},
		{Title: "Stop filling the queue", Command: "queue.stop", Key: "ctrl+x", Show: queueRunning},
		{Title: "Run the folder again", Command: "queue.stop", Key: "ctrl+x", Show: queueIdle},
		{Title: "Filter the rows (type to narrow)…", Command: "view.filter", Key: "/"},
		{Title: "Sort the rows: next order", Command: "strs.sort", Args: Args{Step: 1}, Key: "s"},
		{Title: "Show: next chip (new, known, hits…)", Command: "queue.show", Args: Args{Step: 1}, Key: "] b"},
		{Title: "Show: previous chip", Command: "queue.show", Args: Args{Step: -1}, Key: "[ b"},
		{Title: "Copy the row as plain text", Command: "copy.line", Key: "K"},
		{Title: "Jobs (the queue's, with Cancel)", Command: "jobs.list", Key: "ctrl+w J"},
	},
	views.ObjSettings: {
		{Title: "Change this row", Command: "jump.to", Args: Args{Cursor: true}, Key: "enter"},
		{Title: "Index new files now", Command: "settings.sweep", Key: "ctrl+r", Can: notOnRulesLine},
		{Title: "Add a folder to watch…", Command: "settings.add", Key: "ctrl+a"},
		{Title: "Index the rules' matches", Command: "settings.sweep", Key: "ctrl+r", Can: onRulesLine},
		{Title: "Next theme", Command: "theme.next", Args: Args{Step: 1}, Key: "] T"},
		{Title: "Previous theme", Command: "theme.next", Args: Args{Step: -1}, Key: "[ T"},
		{Title: "Bench-press animation on or off", Command: "settings.splash", Key: "ctrl+w ~"},
		{Title: "Play the bench-press animation", Command: "splash.play", Key: "ctrl+w !"},
		{Title: "Check the plugins that are on", Command: "plugins.check", Key: "g l"},
		{Title: "Use the next agent CLI, or switch the agent off", Command: "settings.agent", Key: "g O"},
		{Title: "Set the agent's model…", Command: "settings.llm", Args: Args{Name: "model"}, Key: "q m"},
		{Title: "Set the agent's timeout…", Command: "settings.llm", Args: Args{Name: "timeout"}, Key: "q t"},
		{Title: "Set the agent's budget…", Command: "settings.llm", Args: Args{Name: "budget"}, Key: "q b"},
		{Title: "When an ask waits for Send", Command: "settings.llm", Args: Args{Name: "confirm"}, Key: "q y"},
		{Title: "Type in this prompt", Command: "settings.prompt", Args: Args{Name: "edit"}, Key: "q e", Can: onPrompt},
		{Title: "Save this prompt", Command: "settings.prompt", Args: Args{Name: "save"}, Key: "q v", Can: onPrompt},
		{Title: "Reset this prompt to the built-in", Command: "settings.prompt", Args: Args{Name: "reset"}, Key: "q z", Can: onPrompt},
		{Title: "Show or hide the fixed core", Command: "settings.prompt", Args: Args{Name: "core"}, Key: "q o"},
		{Title: "Count the corpora again", Command: "settings.open", Key: ","},
		{Title: "Check each corpus's health again", Command: "settings.health", Key: "ctrl+w H"},
		{Title: "Measure each store again", Command: "settings.storage", Key: "ctrl+w S"},
		{Title: "Compact the index", Command: "settings.compact", Key: "ctrl+w C"},
		{Title: "Remove this index backup… (asks first)", Command: "settings.backup.remove", Key: "ctrl+w R", Can: onBackup},
		{Title: "Next result cache cap", Command: "settings.cachecap", Key: "ctrl+w L"},
	},
}

// profileMenu follows the object's items in a view with a filter profile
// (Evidence, Strings).
var profileMenu = []menuSpec{
	{Title: "Next filter", Command: "profile.use", Args: Args{Step: 1}, Key: "] P"},
	{Title: "Previous filter", Command: "profile.use", Args: Args{Step: -1}, Key: "[ P"},
	// The one way to the palette's list, and it says so: a click on a
	// profile's chip never opens the palette.
	{Title: "List this section's filters in the palette…", Command: "profile.pick", Key: "%"},
	{Title: "Edit the filter…", Command: "profile.filter", Key: "g f", Show: hasProfile},
	{Title: "Save as a new profile…", Command: "profile.save", Key: "g s", Show: hasProfile},
	{Title: "This section: back to its profile", Command: "evidence.clear", Key: "\\ \\", Show: isEvidencePanel},
	{Title: "Clear the search", Command: "evidence.search.clear", Key: "\\ s", Show: isEvidencePanel},
}

// searchMenu follows the object's items in an Analysis view, which the
// page's search row searches (searchbar.go): the row's own actions, and
// the steps of a view that finds (Hex, Dis).
var searchMenu = []menuSpec{
	{Title: "Search this view (type to find)…", Command: "view.filter", Key: "/"},
	{Title: "Next match of the search", Command: "search.step", Args: Args{Step: 1}, Key: "f", Show: isFinder},
	{Title: "Previous match of the search", Command: "search.step", Args: Args{Step: -1}, Key: "F", Show: isFinder},
	{Title: "Clear the search", Command: "evidence.search.clear", Key: "\\ s"},
	{Title: "Clear the search and every filter", Command: "strs.clear", Key: "\\ a", Show: isStrings},
}

// panelMenu is the right column of every menu: Go, Rule and Panel, the
// same items in the same rows whatever was clicked.
var panelMenu = []menuSpec{
	{Group: groupGo, Title: "Back", Command: "history.walk", Args: Args{Step: -1}, Key: "ctrl+o"},
	{Group: groupGo, Title: "Forward", Command: "history.walk", Args: Args{Step: 1}, Key: "ctrl+i"},
	{Group: groupGo, Title: "History list…", Command: "history.list", Key: "g j"},
	{Group: groupGo, Title: "Jump to offset…", Command: "jump.to", Key: "g o"},
	{Group: groupGo, Title: "Jump to anything…", Command: "jump.any", Key: "ctrl+k"},
	{Group: groupGo, Title: "Analysis (the sample's views)", Command: "analysis.open", Key: "g a"},
	{Group: groupGo, Title: "Interesting functions", Command: "hood.list", Key: "g i"},
	{Group: groupGo, Title: "Next view", Command: "view.select", Args: Args{Step: 1}, Key: "] v"},
	{Group: groupGo, Title: "Plugin views", Command: "plugin.view", Args: Args{Step: 1}, Key: "g Y"},
	{Group: groupGo, Title: "Close this view", Command: "view.close", Key: "ctrl+w c"},
	{Group: groupGo, Title: "Next sample tab", Command: "tab.select", Args: Args{Step: 1}, Key: "g t"},
	{Group: groupGo, Title: "Open file…", Command: "file.open", Key: "o"},
	{Group: groupGo, Title: "Open folder… (the Queue)", Command: "queue.folder", Key: "ctrl+w o"},
	{Group: groupGo, Title: "Close sample tab", Command: "tab.close", Key: "g q"},
	// COMPARE: the four views that set this file beside the corpus
	// (compare.go), in strip order, and what passes a diff on to Common.
	{Group: groupCompare, Title: "Pivot (who else has this)", Command: "pivot.open", Key: "p", Show: pivotRowHere, Can: canPivotMenu},
	timeMenuItems[0], timeMenuItems[1], timeMenuItems[2],
	{Group: groupCompare, Title: "Common (commonality finder)", Command: "finder.open", Key: "g M"},
	{Group: groupCompare, Title: "Diff two samples", Command: "diff.open", Key: "d", Show: notDiffView},
	{Group: groupCompare, Title: "Diff: both → Common", Command: "diff.common", Key: "g ="},
	{Group: groupCompare, Title: "Empty the sample selection", Command: "marks.clear", Args: Args{Name: "picks"}, Key: "g V"},
	{Group: groupRule, Title: "New rule (blank, no sample)", Command: "rule.new", Key: "ctrl+n"},
	{Group: groupRule, Title: "New rule from mutations…", Command: "rule.mutate", Key: "w M"},
	{Group: groupRule, Title: "New rule from this function", Command: "code.label", Key: "g L"},
	{Group: groupRule, Title: "Detection cart", Command: "cart.list", Key: "C"},
	{Group: groupRule, Title: "Rule wizard", Command: "wizard.open", Key: "W"},
	{Group: groupRule, Title: "Agent page", Command: "agent.page", Key: "q p"},
	{Group: groupRule, Title: "Publish", Command: "wizard.publish", Key: "P", Panel: wizardPanel},
	{Group: groupRule, Title: "Rules (every rule)", Command: "library.open", Key: "L"},
	{Group: groupRule, Title: "Rules: next part", Command: "rules.focus", Args: Args{Step: 1}, Key: "] j", Show: onRules},
	{Group: groupPanel, Title: "Inspector: detail / pivot list", Command: "rules.focus", Args: Args{Step: 1}, Key: "] j", Show: onSidePane},
	{Group: groupPanel, Title: "Pivot list (Inspector pane)", Command: "pivot.focus", Key: "ctrl+w p", Show: notSidePane},
	{Group: groupPanel, Title: "Undo", Command: "undo", Key: "ctrl+z", Show: hasUndo}, // only with something to put back (undo.go)
	{Group: groupPanel, Title: "Settings (corpora, rules, theme)", Command: "settings.open", Key: ","},
	{Group: groupPanel, Title: "Copy line as plain text", Command: "copy.line", Key: "K"},
	{Group: groupPanel, Title: "Copy: add this line", Command: "copy.line", Args: Args{Name: "add"}, Key: "J"},
	{Group: groupPanel, Title: "Copy every line shown as plain text", Command: "copy.line", Args: Args{Name: "all"}, Key: "V"},
	{Group: groupPanel, Title: "Select text to copy", Command: "copy.select", Key: selectKey},
	{Group: groupPanel, Title: "Zoom panel", Command: "panel.zoom", Key: "z"},
	{Group: groupPanel, Title: "Reset the borders", Command: "panels.reset", Key: "ctrl+w 0"},
	{Group: groupPanel, Title: "Quit staticbench", Command: "app.quit", Key: "ctrl+q"},
	{Group: groupPanel, Title: "Explain this view", Command: "explain.view", Key: "f1"},
	{Group: groupPanel, Title: "Keys for this view", Command: "keys.sheet", Key: "?"},
}

// --- the items' own checks ---

func queueRunning(a *App, _ layout.ID) bool { return a.fq.run != nil }
func queueIdle(a *App, _ layout.ID) bool    { return a.fq.run == nil }

// queueRowOpens: a row that was not triaged says why instead (but one
// too big for the queue opens on its own).
func queueRowOpens(a *App, id layout.ID) (bool, string) {
	v, ok := a.panels[id].view().(*qview.View)
	if !ok {
		return false, noQueue
	}
	r, ok := v.CursorRow()
	switch {
	case !ok:
		return false, "no row under the cursor"
	case r.State != qrow.Done && !strings.HasPrefix(r.Reason, "over "):
		return false, termsafe.Line(r.Reason)
	}
	return true, ""
}

const fileLevel = "a file-level match has no bytes"

// notRuleRow: the row is not a YARA-X rule's match, which the cart does
// not take.
func notRuleRow(a *App, id layout.ID) bool { return !yaraRowHere(a, id) }

func notInCart(a *App, id layout.ID) bool { return !inCartHere(a, id) }

func canJumpMatch(a *App, id layout.ID) (bool, string) {
	return cursorHasMatches(a, id), fileLevel
}

func canFuncEvidence(a *App, id layout.ID) (bool, string) {
	return cursorHasMatches(a, id) || hasMatches(a, id), fileLevel
}

func canPivotHere(a *App, id layout.ID) (bool, string) {
	if a.pivotDB == nil {
		return false, "no corpus index to pivot in"
	}
	return canPivot(a, id), "this is not in the corpus index (strings are probed, not indexed)"
}

func canLibRef(a *App, id layout.ID) (bool, string) {
	return libRefHere(a, id), "this rule names no reference binary"
}

func canInFunction(a *App, id layout.ID) (bool, string) { return inFunction(a, id), noFunction }

func hasSamples(a *App, _ layout.ID) bool { return len(a.samples) > 1 }

func hasMatches(a *App, _ layout.ID) bool { return len(a.selMatches()) > 0 }

func cursorHasMatches(a *App, id layout.ID) bool {
	a.followCursor(id)
	return len(a.selMatches()) > 0
}

// marksHere: Space marks the row under the panel's cursor (in the
// Evidence panel a heading or a path's row is folded by it instead).
func marksHere(a *App, id layout.ID) bool {
	p := a.panels[id]
	if p == nil {
		return false
	}
	if _, ok := p.view().(views.KeyMarker); !ok {
		return false
	}
	if cm, ok := p.view().(interface{ CursorMarkable() bool }); ok {
		return cm.CursorMarkable()
	}
	return true
}

func isFolder(a *App, id layout.ID) bool {
	_, ok := a.panels[id].view().(views.Folder)
	return ok
}

func isLocator(a *App, id layout.ID) bool {
	_, ok := a.panels[id].view().(views.Locator)
	return ok
}

func isLister(a *App, id layout.ID) bool {
	_, ok := a.panels[id].view().(views.Lister)
	return ok
}

// isSearcher reports whether the panel's view is searched by the
// Analysis page's search row, and isFinder whether it steps through what
// the search finds (searchbar.go).
func isSearcher(a *App, id layout.ID) bool { return a.searcher(id) != nil }

func isStrings(a *App, id layout.ID) bool {
	_, ok := a.searcher(id).(*strs.View)
	return ok
}

func isFinder(a *App, id layout.ID) bool {
	_, ok := a.searcher(id).(views.Finder)
	return ok
}

func isEvidencePanel(a *App, id layout.ID) bool {
	_, ok := a.panels[id].view().(views.EvidenceStepper)
	return ok
}

// hasProfile reports whether the filter the keys step in the panel is a
// profile's: the strings' filter (the STRINGS section, the Strings view)
// is a chip with three choices, with no expression to edit or save.
func hasProfile(a *App, id layout.ID) bool {
	v, ok := a.panels[id].view().(views.Profiled)
	return ok && a.lens(v.LensName()) != nil
}

func isProfiled(a *App, id layout.ID) bool {
	_, ok := a.panels[id].view().(views.Profiled)
	return ok
}

type menuItem struct {
	title string
	key   string
	cmd   CommandID
	args  Args
	group int
	off   bool   // it cannot run now: drawn dim
	why   string // when off: the reason
	spec  *menuSpec
	panel layout.ID   // the menu's panel, for the item's own check
	rect  layout.Rect // where it was last drawn; empty when scrolled away
}

type contextMenu struct {
	title string
	head  string // the left column's heading: the kind of object
	items []menuItem
	sel   int
	x, y  int         // where it opened (the pointer, or the panel's corner)
	rect  layout.Rect // where it was last drawn, for clicks
	top   int         // first row shown, when the rows do not all fit
	grid  [][]int     // last drawn: per column, each row's item, or -1
}

func (m *contextMenu) move(d int) {
	if n := len(m.items); n > 0 {
		m.sel = ((m.sel+d)%n + n) % n
	}
}

// side moves the selection to the other column, to the item nearest its
// row.
func (m *contextMenu) side() {
	if len(m.grid) < 2 {
		return
	}
	col, row := -1, 0
	for c, rows := range m.grid {
		if r := slices.Index(rows, m.sel); r >= 0 {
			col, row = c, r
		}
	}
	if col < 0 {
		return
	}
	other := m.grid[1-col]
	best := -1
	for r, it := range other {
		if it >= 0 && (best < 0 || abs(r-row) < abs(best-row)) {
			best = r
		}
	}
	if best >= 0 {
		m.sel = other[best]
	}
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// objectTitle names what the menu is for.
func (a *App) objectTitle(obj views.Object) string {
	switch obj {
	case views.ObjBytes:
		if a.hexView != nil && a.hexView.Selecting() {
			return "selection"
		}
		return "byte"
	case views.ObjEvidence, views.ObjString:
		if e := a.selEntry(); e != nil {
			return e.Kind.String() + " " + termsafe.Line(e.Value) // the sample's text, its hidden characters shown
		}
	case views.ObjFold:
		return "section"
	case views.ObjNode:
		return "structure"
	case views.ObjMatch:
		return "match"
	case views.ObjSample:
		return "sample"
	case views.ObjCommon:
		return "shared item"
	case views.ObjDiff:
		return "diff line"
	case views.ObjXref:
		return "xref"
	case views.ObjUse:
		return "used by this function"
	case views.ObjPlugin:
		if v, _, ok := a.pluginShown(a.focus); ok {
			return "row of " + v.Name()
		}
		return "plugin row"
	case views.ObjInst:
		if v := a.dis.view; v != nil && v.Function() != nil {
			return fmt.Sprintf("instruction · sub_%x", v.Function().Func.Start)
		}
		return "instruction"
	case views.ObjFunc:
		return "function"
	case views.ObjDerived:
		return "derived buffer"
	case views.ObjCarved:
		if r, ok := a.carvedTarget(Args{}); ok {
			return a.carveLabel(r)
		}
		return "carved object"
	case views.ObjCartItem:
		if fp, ok := a.panels[a.focus].view().(views.CartPicker); ok {
			if it, ok := fp.CursorItem(); ok {
				return "cart item " + it.ID.String()
			}
		}
		return "cart item"

	}
	return ""
}

// objectHeads are the left column's headings.
var objectHeads = map[views.Object]string{
	views.ObjBytes: "BYTES", views.ObjEvidence: "EVIDENCE", views.ObjString: "STRING", views.ObjFold: "SECTION",
	views.ObjNode: "STRUCTURE", views.ObjInst: "INSTRUCTION", views.ObjUse: "USE", views.ObjFunc: "FUNCTION", views.ObjXref: "XREF",
	views.ObjSample: "SAMPLE", views.ObjMatch: "MATCH", views.ObjCartItem: "CART ITEM",
	views.ObjWizRule: "RULE TEXT", views.ObjLibEntry: "PUBLISHED RULE",
	views.ObjLibrary: "RULES", views.ObjWizVariant: "VARIANTS", views.ObjWizTest: "RULE TEST",
	views.ObjWizMeta: "METADATA", views.ObjDerived: "DERIVED BUFFER",
	views.ObjCarved: "CARVED", views.ObjCommon: "SHARED ITEM", views.ObjDiff: "DIFF", views.ObjSettings: "SETTING",
	views.ObjPlugin: "PLUGIN ROW", views.ObjAgent: "AGENT", views.ObjQueue: "QUEUE", views.ObjStatus: "STATUS", views.ObjWizRules: "RULE IN PROGRESS",
}

// menuCheck is whether the item can run now and, when not, why: the
// command's answer, then the item's own.
func (a *App) menuCheck(it *menuItem) (bool, string) {
	if ok, why := a.Can(it.cmd, it.args); !ok {
		return false, why
	}
	if it.spec != nil && it.spec.Can != nil {
		if ok, why := it.spec.Can(a, it.panel); !ok {
			return false, why
		}
	}
	return true, ""
}

// openMenu builds the context menu of panel id for the object at p (a
// right-click) or under the cursor (p nil: the menu key), and shows it
// at (x, y).
func (a *App) openMenu(id layout.ID, p *views.Point, x, y int) {
	pn := a.panels[id]
	if pn == nil {
		return
	}
	a.keys.Reset()
	if s := a.tsel; s != nil {
		// A right-click on a text selection: its own
		// copies, and the panel's items. The cursor stays where it is.
		items := a.menuItems(id, selectionMenu)
		items = append(items, a.menuItems(id, panelMenu)...)
		title := "selected text"
		if s.snap != nil {
			title = plural(len(s.snap.text), "line") + " selected"
		}
		a.menu = &contextMenu{title: title, head: "SELECTION", items: items, x: x, y: y}
		return
	}
	obj := views.ObjNone
	switch v := pn.view().(type) {
	case views.Contexter:
		if p != nil {
			// A right-click takes the cursor to the row it is on, so the
			// menu's items act on the row that was clicked (before,
			// they acted on the cursor's row, wherever that was).
			if nav, ok := v.(views.Navigator); ok {
				nav.MoveTo(*p)
			}
			obj = v.ObjectAt(*p)
		} else {
			obj = v.CursorObject()
		}
	case views.Seeker: // hex: the byte under the pointer, keeping a selection it is inside
		obj = views.ObjBytes
		if nav, ok := v.(views.Navigator); ok && p != nil {
			if loc, ok := v.(views.Locator); ok {
				off, _, hit := loc.SpanAt(*p)
				lo, n, sel := loc.CursorSpan()
				inSel := sel && n > 1 && off >= lo && off < lo+n
				if hit && !inSel {
					if s, ok := v.(views.Selecter); ok && s.Selecting() {
						s.ToggleSelect()
					}
					nav.MoveTo(*p)
				}
			}
		}
	}
	a.followCursor(id)
	var items []menuItem
	add := func(specs []menuSpec) { items = append(items, a.menuItems(id, specs)...) }
	add(menuTable[obj])
	if obj == views.ObjBytes || obj == views.ObjNode { // the saved recipes
		add(a.recipeMenu())
		add(a.pluginTransformMenu()) // the transform plugins that are on
	}
	if isProfiled(a, id) {
		add(profileMenu)
	}
	if isSearcher(a, id) {
		add(searchMenu)
	}
	add(a.pluginViewMenu()) // the view plugins that are on, each by its tab's name
	add(panelMenu)
	title := a.objectTitle(obj)
	if title == "" {
		title = a.title(id)
	}
	head := objectHeads[obj]
	if head == "" {
		if v := pn.view(); v != nil {
			head = strings.ToUpper(v.Name())
		}
	}
	a.menu = &contextMenu{title: title, head: head, items: items, x: x, y: y}
}

// menuItems makes panel id's menu items from specs: the ones that show,
// each with whether it can run now.
func (a *App) menuItems(id layout.ID, specs []menuSpec) []menuItem {
	var items []menuItem
	for i := range specs {
		sp := &specs[i]
		if sp.Show != nil && !sp.Show(a, id) {
			continue
		}
		it := menuItem{title: sp.Title, cmd: sp.Command, args: sp.Args, group: sp.Group, spec: sp, panel: id}
		if sp.Command == "undo" {
			it.title = a.undoTitle() // what it would put back (undo.go)
		}
		if sp.Command == "match.here" {
			it.title = a.matchHereTitle() // the rules' names (matchhere.go)
		}
		it.key, _ = a.reg.KeyNow(sp.Key) // the key it has now ([keys]); none when it was unbound
		it.args.Panel = id
		if sp.Panel != nil {
			if pid := sp.Panel(a); pid != "" {
				it.args.Panel = pid
			}
		}
		if it.key == "ctrl+i" && !a.kbdEnhanced {
			it.key = "] ]" // Ctrl-I arrives as Tab here
		}
		ok, why := a.menuCheck(&it)
		it.off, it.why = !ok, why
		items = append(items, it)
	}
	return items
}

// rightPress opens the context menu for what is under the pointer
// (through the menu.open command, as every gesture runs one).
func (a *App) rightPress(m tea.Mouse) tea.Cmd {
	id, local, ok := a.hitPanel(m.X, m.Y)
	if !ok {
		return nil
	}
	r, _ := a.layout.Rect(id)
	a.focus = id
	a.menuAt = [2]int{m.X, m.Y}
	args := Args{Panel: id}
	if top := a.bodyTop(id); local.X >= 1 && local.X <= r.W-2 && local.Y >= top && local.Y <= r.H-2 {
		// On the Rules page the part under the pointer gets the keys,
		// and the point is a point of that part.
		pt := views.Point{X: local.X - 1, Y: local.Y - top}
		a.focusPart(id, pt)
		_, pt = a.panels[id].viewAt(pt)
		args.Point, args.X, args.Y = true, pt.X, pt.Y
	}
	return a.Run(mouseCommand(RightClick, TargetPanel), args)
}

// cmdMenu opens the panel's context menu: for the object under the
// pointer (right-click) or under the cursor (Shift-F10, "g m", the
// palette).
func (a *App) cmdMenu(args Args) tea.Cmd {
	id := a.target(args)
	r, ok := a.layout.Rect(id)
	if !ok || r.Empty() {
		return nil
	}
	if args.Point {
		a.openMenu(id, &views.Point{X: args.X, Y: args.Y}, a.menuAt[0], a.menuAt[1])
		return nil
	}
	x, y := r.X+2, r.Y+2
	if a.menuAt != [2]int{} && r.Contains(a.menuAt[0], a.menuAt[1]) {
		x, y = a.menuAt[0], a.menuAt[1] // a right-click on the title
	}
	a.menuAt = [2]int{}
	a.openMenu(id, nil, x, y)
	return nil
}

func (a *App) closeMenu() { a.menu = nil }

// runMenuItem runs item i and closes the menu. An item that cannot run
// (asked again now: a scan may have finished since the menu opened)
// keeps the menu open and says why in the status bar, as a dim toolbar
// button does.
func (a *App) runMenuItem(i int) tea.Cmd {
	m := a.menu
	if m == nil || i < 0 || i >= len(m.items) {
		return nil
	}
	it := &m.items[i]
	m.sel = i
	ok, why := a.menuCheck(it)
	if it.off, it.why = !ok, why; !ok {
		a.status = it.title + ": " + why
		return nil
	}
	cmd, args := it.cmd, it.args
	a.closeMenu()
	a.status = ""
	return a.Run(cmd, args)
}

func (a *App) menuKey(k tea.KeyPressMsg) tea.Cmd {
	m := a.menu
	switch k.String() {
	case "esc", "q":
		a.closeMenu()
	case "enter", "space":
		return a.runMenuItem(m.sel)
	case "up", "k", "ctrl+p":
		m.move(-1)
	case "down", "j", "ctrl+n":
		m.move(1)
	case "left", "right", "h", "l", "tab", "shift+tab":
		m.side()
	}
	return nil
}

func (a *App) menuPress(m tea.Mouse) tea.Cmd {
	if !a.menu.rect.Contains(m.X, m.Y) {
		a.closeMenu() // a click outside closes the overlay
		return nil
	}
	if m.Button != tea.MouseLeft {
		return nil
	}
	for i := range a.menu.items {
		if a.menu.items[i].rect.Contains(m.X, m.Y) {
			return a.runMenuItem(i)
		}
	}
	return nil
}

// menuCell is one row of a menu column: a group heading, an item, a dim
// note, or blank.
type menuCell struct {
	text string // a heading or a note
	note bool
	item int // index into the items, or -1
}

const (
	menuNothing = "nothing under the cursor"
	menuKeys    = "j/k move · h/l column · Enter runs · Esc closes"
	menuColMin  = 26 // a column is not squeezed below this before the two stack
)

// menuColumns lays the items out as the left column (the object's) and
// the right one (Go, Rule, Panel).
func (m *contextMenu) columns() (left, right []menuCell) {
	left = append(left, menuCell{text: m.head, item: -1})
	last := groupObject
	for i := range m.items {
		it := &m.items[i]
		if it.group == groupObject {
			left = append(left, menuCell{item: i})
			continue
		}
		if it.group != last {
			right = append(right, menuCell{text: groupHeads[it.group], item: -1})
			last = it.group
		}
		right = append(right, menuCell{item: i})
	}
	if len(left) == 1 {
		left = append(left, menuCell{text: menuNothing, note: true, item: -1})
	}
	return left, right
}

// menuLayer draws the menu at its anchor, kept on screen: two columns
// side by side, or one above the other when the terminal is too narrow.
// Rows that do not fit scroll with the selection.
func (a *App) menuLayer() *layer {
	m := a.menu
	tk := a.tk
	width := func(cells []menuCell) int {
		w := 0
		for _, c := range cells {
			if c.item < 0 {
				w = max(w, ansi.StringWidth(c.text))
				continue
			}
			it := &m.items[c.item]
			w = max(w, 1+ansi.StringWidth(it.title)+2+ansi.StringWidth(it.key))
		}
		return w
	}
	left, right := m.columns()
	lw, rw := width(left), width(right)
	cols, ws := [][]menuCell{left, right}, []int{lw, rw}
	// The frame is "│ " + column + " │ " + column + " │".
	if over := lw + rw + 7 - a.w; over > 0 {
		if lw-over >= menuColMin {
			ws[0] = lw - over // cut the object's titles before stacking
		} else {
			cols, ws = [][]menuCell{append(left, right...)}, []int{min(max(lw, rw), max(a.w-4, 1))}
		}
	}
	inner := 2 // the padding inside the borders
	for i, w := range ws {
		inner += w
		if i > 0 {
			inner += 3
		}
	}
	// A long title (a string's whole value) is cut, not fitted: it adds
	// no more than the hint line needs (it made the
	// menu as wide as the screen).
	inner = max(inner, min(ansi.StringWidth(m.title)+3, ansi.StringWidth(menuKeys)+2, max(a.w-2, 4)))
	rows := 0
	for _, c := range cols {
		rows = max(rows, len(c))
	}
	// Two borders, the rule and the reason line.
	vis := max(min(rows, a.h-4), 1)
	selRow := 0
	for _, c := range cols {
		for r, cell := range c {
			if cell.item == m.sel {
				selRow = r
			}
		}
	}
	m.top = min(max(min(m.top, selRow), selRow-vis+1), max(rows-vis, 0))
	if selRow <= 1 {
		m.top = 0 // keep the heading over the first item
	}
	w, h := inner+2, vis+4
	x := min(max(m.x, 0), max(a.w-w, 0))
	y := min(max(m.y, 0), max(a.h-h, 0))
	m.rect = layout.Rect{X: x, Y: y, W: w, H: h}
	for i := range m.items {
		m.items[i].rect = layout.Rect{}
	}
	m.grid = m.grid[:0]
	for _, c := range cols {
		g := make([]int, len(c))
		for r, cell := range c {
			g[r] = cell.item
		}
		m.grid = append(m.grid, g)
	}

	border := func(s string) string { return tk.Render(theme.BorderFocus, s) }
	pad := func(s string, n int) string { return s + strings.Repeat(" ", max(n-ansi.StringWidth(s), 0)) }
	cell := func(c menuCell, cw, cx, cy int) string {
		switch {
		case c.item < 0 && c.note:
			return tk.Render(theme.Dim, pad(ansi.Truncate(" "+c.text, cw, "…"), cw))
		case c.item < 0:
			return tk.Render(theme.Title, pad(ansi.Truncate(c.text, cw, "…"), cw))
		}
		it := &m.items[c.item]
		it.rect = layout.Rect{X: cx, Y: cy, W: cw, H: 1}
		// The gutter marks the selection and, for themes without a dim
		// colour, an item that cannot run.
		gutter, role := " ", theme.Text
		if it.off {
			gutter, role = "·", theme.Dim
		}
		if c.item == m.sel {
			gutter, role = "▸", theme.Cursor
		}
		kw := ansi.StringWidth(it.key)
		t := ansi.Truncate(gutter+it.title, max(cw-kw-2, 1), "…")
		return tk.Render(role, pad(ansi.Truncate(pad(t, cw-kw)+it.key, cw, ""), cw))
	}
	var b strings.Builder
	b.WriteString(a.boxTop(" "+m.title+" ", "", inner))
	for r := m.top; r < m.top+vis; r++ {
		b.WriteString("\n" + border("│") + " ")
		cx := x + 2
		for i, c := range cols {
			if i > 0 {
				b.WriteString(border(" │ "))
				cx += 3
			}
			cw := ws[i]
			if i == len(cols)-1 {
				cw = inner - 2 - (cx - x - 2) // the last column takes what a long title added
			}
			if r < len(c) {
				b.WriteString(cell(c[r], cw, cx, y+1+r-m.top))
			} else {
				b.WriteString(strings.Repeat(" ", cw))
			}
			cx += cw
		}
		b.WriteString(" " + border("│"))
	}
	b.WriteString("\n" + border("├"+strings.Repeat("─", inner)+"┤"))
	why := ""
	if m.sel >= 0 && m.sel < len(m.items) && m.items[m.sel].off {
		why = " · " + m.items[m.sel].title + ": " + m.items[m.sel].why
	}
	b.WriteString("\n" + border("│") + tk.Render(theme.Dim, pad(ansi.Truncate(why, inner, "…"), inner)) + border("│"))
	hint := menuKeys
	if vis < rows {
		hint = fmt.Sprintf("rows %d–%d of %d · j/k scroll", m.top+1, m.top+vis, rows)
	}
	b.WriteString("\n" + a.boxBottom(" "+hint+" ", inner))
	return newLayer(a.tk.Paint(b.String(), theme.FillBar)).X(x).Y(y).Z(20).ID("menu")
}

// MenuOpen reports whether a context menu is showing, and its items'
// titles: the object's, then Go, Rule and Panel. Greyed items are listed
// too (MenuItems says which).
func (a *App) MenuOpen() (bool, []string) {
	if a.menu == nil {
		return false, nil
	}
	out := make([]string, len(a.menu.items))
	for i, it := range a.menu.items {
		out[i] = it.title
	}
	return true, out
}

// MenuItem is one item of the open menu, for tests and the gate.
type MenuItem struct {
	Title, Key string
	Group      int    // groupObject, groupGo, groupRule, groupPanel
	Off        bool   // greyed: it cannot run now
	Why        string // when Off: the reason shown
	X, Y       int    // a cell of the item in the last frame; -1 when scrolled away
}

// MenuItems lists the open menu's items in order.
func (a *App) MenuItems() []MenuItem {
	if a.menu == nil {
		return nil
	}
	out := make([]MenuItem, len(a.menu.items))
	for i, it := range a.menu.items {
		out[i] = MenuItem{Title: it.title, Key: it.key, Group: it.group, Off: it.off, Why: it.why, X: -1, Y: -1}
		if !it.rect.Empty() {
			out[i].X, out[i].Y = it.rect.X+2, it.rect.Y
		}
	}
	return out
}
