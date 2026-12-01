package tui

import (
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	libview "staticbench/internal/tui/views/library"
	qview "staticbench/internal/tui/views/queue"
	statusview "staticbench/internal/tui/views/status"
	"staticbench/internal/tui/views/strs"
)

// Applies: whether a command can run now and, when it cannot,
// why. One answer per command, read by the context menu (a greyed item and
// its reason line), the toolbar (a dim button and its status line) and
// the command palette and the chord popup, so
// they never disagree. cmdViews (keyhelp.go) is not this: it only says
// which view a command belongs to, for the order of the key help.
// TestCanCoversViews keeps the two in step: a command cmdViews ties to a
// view has a check here.
//
// A check reads what is in memory and changes nothing the analyst sees, so
// the toolbar may ask on every frame. A command with no entry always
// applies: it then says what it could not do in the status bar, as it
// always did. TestCanTable checks the IDs.

// canFn is one command's check. args are the Args the command would run
// with; args.Panel names the panel ("" is the focused one).
type canFn func(a *App, args Args) (bool, string)

const (
	noSample   = "no sample open"
	noCode     = "this file has no code this build can disassemble"
	noFunction = "open a function first (g F on a hit, or g i for the list)"
	noWizard   = "open the rule wizard first (W)"
	noLibrary  = "open the detection library first (L)"
	noStrings  = "only the Strings view has this"
)

// Can reports whether command id applies with args and, when not, why.
func (a *App) Can(id CommandID, args Args) (bool, string) {
	if f := cmdCan[id]; f != nil {
		if ok, why := f(a, args); !ok {
			return false, why
		}
	}
	return true, ""
}

// when turns a menu predicate into a check with a reason.
func when(p func(*App, layout.ID) bool, why string) canFn {
	return func(a *App, args Args) (bool, string) {
		if !p(a, a.target(args)) {
			return false, why
		}
		return true, ""
	}
}

// every passes when each check does, and gives the first reason.
func every(cs ...canFn) canFn {
	return func(a *App, args Args) (bool, string) {
		for _, c := range cs {
			if ok, why := c(a, args); !ok {
				return false, why
			}
		}
		return true, ""
	}
}

func canSample(a *App, _ Args) (bool, string) {
	if a.buf == nil {
		return false, noSample
	}
	return true, ""
}

// canCase: the sample's case can take cart items.
func canCase(a *App, args Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case a.provisional:
		return false, "the sample is still being hashed"
	case !a.cs.ready:
		return false, "the case is still loading"
	}
	return true, ""
}

var canCode = every(canSample, when(canDisasm, noCode))

func canWalk(a *App, args Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case args.Step < 0 && !canBack(a, ""):
		return false, "nothing to go back to: no jump made yet"
	case args.Step > 0 && !canForward(a, ""):
		return false, "nothing to go forward to: this is the newest jump"
	}
	return true, ""
}

func canHistory(a *App, _ Args) (bool, string) {
	switch {
	case a.buf == nil:
		return false, noSample
	case len(a.jumps.locs) == 0 && len(a.hist.locs) == 0:
		return false, "no jump made yet"
	}
	return true, ""
}

// canNewRule: g L has a function to take the code from.
func canNewRule(a *App, _ Args) (bool, string) {
	if a.buf == nil {
		return false, noSample
	}
	if a.csig.scan != nil {
		return true, ""
	}
	if v := a.dis.view; v == nil || v.Function() == nil || !a.dis.landed {
		return false, noFunction
	}
	return true, ""
}

func canPublish(a *App, _ Args) (bool, string) {
	switch {
	case wizardPanel(a) == "":
		return false, noWizard
	case a.wizTab().wiz.draft == nil:
		return false, "the wizard is still loading"
	}
	return true, ""
}

// canMatchStep: Tab and Shift-Tab need a selected evidence with matches;
// a click on a match row (Cursor) names its own.
func canMatchStep(a *App, args Args) (bool, string) {
	switch {
	case args.Cursor || args.Point || onRules(a, a.target(args)):
		return true, ""
	case a.selEntry() == nil:
		return false, "no evidence is selected"
	case len(a.selMatches()) == 0:
		return false, "the selected evidence has no matches in the file"
	}
	return true, ""
}

func canViewStep(a *App, args Args) (bool, string) {
	p := a.panels[a.target(args)]
	if p.onPage() && args.View == 0 {
		return false, pageNoViews(p)
	}
	if args.View == 0 && (p == nil || len(p.shown()) < 2) {
		return false, "this panel has one view"
	}
	return true, ""
}

func canHoodCart(a *App, args Args) (bool, string) {
	if ok, why := canCode(a, args); !ok {
		return false, why
	}
	id := a.target(args)
	switch {
	case !hasHoods(a, id):
		return false, "the function list is not built yet (g i)"
	case !hoodHereApplies(a, id):
		return false, "no function with a neighborhood here"
	}
	return true, ""
}

// wizOrLib: the wizard's i, T, P and w e are the drawer's in the Library
// (libdrawer.go).
func wizOrLib(c canFn) canFn {
	return func(a *App, args Args) (bool, string) {
		if a.inLibrary(args) {
			return true, ""
		}
		return c(a, args)
	}
}

// inWizard: the panel shows the rule wizard with a draft.
func inWizard(a *App, args Args) (bool, string) {
	if _, ok := a.wizAt(a.target(args)); !ok || a.wizTab().wiz.draft == nil {
		return false, noWizard
	}
	return true, ""
}

// canRuleItem: the Cart's cursor is on an item of the rule in progress,
// and the rule gives its items clauses.
func canRuleItem(a *App, args Args) (bool, string) {
	_, why := a.ruleEntry(args)
	return why == "", why
}

// canWizItem: that item can take a clause.
func canWizItem(a *App, args Args) (bool, string) {
	e, why := a.ruleEntry(args)
	switch {
	case why != "":
		return false, why
	case e.Why != "":
		return false, "this item cannot take a clause: " + e.Why
	}
	return true, ""
}

// wizOrCart: w v is the wizard's, and the Cart's on an item of the rule.
func wizOrCart(c canFn) canFn {
	return func(a *App, args Args) (bool, string) {
		if a.onCart(args) {
			_, _, why := a.ruleItemAt(args, false)
			return why == "", why
		}
		return c(a, args)
	}
}

// inView passes when the panel's view is a T: the type the command's own
// viewOf (or wizTarget, libTarget) asks for before it does anything.
func inView[T any](why string) canFn {
	return func(a *App, args Args) (bool, string) {
		if p := a.panels[a.target(args)]; p != nil {
			if _, ok := p.view().(T); ok {
				return true, ""
			}
		}
		return false, why
	}
}

// canCopyOffset: Y copies a sample's hash in a sample list and an offset
// in a view that has them.
func canCopyOffset(a *App, args Args) (bool, string) {
	if ok, _ := inView[views.SamplePicker]("")(a, args); ok {
		return true, ""
	}
	return inView[views.Locator]("nothing in this view has an offset")(a, args)
}

var (
	inLibrary      = inView[*libview.View](noLibrary)
	inStrings      = inView[views.Lister](noStrings)
	inFLOSSChips   = inView[views.FLOSSChipper](noStrings)
	inFunctionView = when(inFunction, noFunction)
	wizMany        = every(inWizard, when(wizMulti, "the rule has one variant (w v forks another)"))
)

// canStrClear: the Strings view, with its search or a chip set.
func canStrClear(a *App, args Args) (bool, string) {
	if ok, why := inStrings(a, args); !ok {
		return false, why
	}
	if v, ok := a.panels[a.target(args)].view().(*strs.View); !ok || !v.Filtered() {
		return false, nothingToClear
	}
	return true, ""
}

// nothingToClear is what strs.clear says with nothing set.
const nothingToClear = "Strings: nothing to clear (the search is empty and every chip is on its default)"

// cmdCan is the table. Checks that depend on the kind of object under the
// cursor, not on the command, are the menu items' own (menuSpec.Can).
var cmdCan = map[CommandID]canFn{
	"copy.selection": canCopySelection,
	"view.filter":    canFilter,
	"search.step":    canSearchStep,
	"history.walk":   canWalk,
	"history.list":   canHistory,
	"tab.select":     every(canSample, when(hasSamples, "only one sample is open")),
	"tab.close":      canSample,
	"view.select":    canViewStep,
	"view.close":     canCloseView,

	"settings.health":        canHealth,
	"settings.compact":       canCompact,
	"settings.backup.remove": canBackup,

	// With no agent to ask, everything of the agent's is off together
	// (settings.agent, settings.llm and settings.prompt stay, so one can
	// be switched on; so does agent.stop: a turn that is running can
	// always be stopped).
	"status.page":    canStatus,
	"status.rerun":   every(canStatus, inView[*statusview.View](noStatus)),
	"agent.ask":      canAgent,
	"agent.page":     canAgent,
	"agent.send":     canAgent,
	"agent.rule":     canAgent,
	"agent.followup": canAgent,
	"agent.keep":     canAgent,
	"agent.again":    canAgent,
	"agent.use":      canAgent,
	"agent.thread":   canAgent,
	"agent.help":     canAgent,
	"agent.install":  canAgent,

	"plugin.view":    canPluginView,
	"plugin.refresh": canPluginRefresh,

	"sel.range":             inView[views.Selecter]("only the Hex view selects bytes; Strings and Common mark rows, Pivot picks them (drag over this list's rows to select them as text)"),
	"marks.clear":           canMarksClear,
	"copy.offset":           canCopyOffset,
	"sample.open":           canOpenSample,
	"diff.open":             canDiff,
	"diff.step":             canDiffStep,
	"diff.common":           canDiffCommon,
	"view.fold":             canPickRows,
	"select.all":            canSelectAll,
	"pivot.split":           inDiffOrSamples,
	"pivot.pin":             canPivotPin,
	"pivot.focus":           canSample,
	"pivot.compose":         canPivotCompose,
	"pivot.time":            canPivotTime,
	"finder.open":           canFinder,
	"select.tabs":           every(canSample, when(hasSamples, "only one sample is open")),
	"strs.sort":             inView[views.Sorter]("this view has no sort order"),
	"strs.reverse":          inView[views.SortReverser]("this view's sort has no reverse"),
	"strs.kind":             inStrings,
	"strs.minlen":           inStrings,
	"strs.wrap":             inStrings,
	"strs.clear":            canStrClear,
	"strs.source":           inFLOSSChips,
	"strs.tags":             inFLOSSChips,
	"strs.section":          inFLOSSChips,
	"strs.structure":        inFLOSSChips,
	"rule.show":             canRuleShow,
	"profile.hide":          inView[views.EvidenceCursor]("no evidence list in this view"),
	"evidence.clear":        canEvClear,
	"evidence.search.clear": canSearchClear,
	"xref.open":             inView[views.XrefPicker]("list the xrefs first (g x), then pick one in the Xrefs view"),

	"cart.note":   canCase,
	"cart.remove": canCase,
	"queue.show":  inView[*qview.View](noQueue),
	"queue.stop":  canQueueStop,
	"jobs.list":   canJobs,
	"jobs.cancel": canJobs,

	"cart.toggle": canCase,
	"cart.list":   canCase,
	"cart.copy":   canCase,
	"wizard.open": canWizardOpen,
	"cart.add":    canCartAdd,
	"cart.clear":  canCartClear,

	"match.step":  canMatchStep,
	"match.here":  canMatchHere,
	"region.step": every(canSample, when(hasRegions, "no region map for this file")),

	"dis.range":        every(canSample, when(canLinear, noCode+" (A picks an architecture for raw bytes)")),
	"dis.arch":         canRawArch,
	"derive.open":      canDerive,
	"derive.source":    canDeriveSource,
	"derive.scan":      canDeriveScan,
	"recipe.edit":      canRecipeEdit,
	"strings.mutate":   canStringsMutate,
	"strings.floss":    canRunFLOSS,
	"rule.mutate":      canRuleMutate,
	"recipe.apply":     canRecipeApply,
	"recipe.again":     canRecipeAgain,
	"transform.base64": canSpan,
	"xor.brute":        canSpan,
	"xor.scan":         canXorScan,
	"carve.open":       canCarveOpen,
	"carve.step":       every(canSample, when(hasCarved, "nothing was carved from this file")),
	"carve.expand":     canArchive,
	"carve.password":   canCarvePassword,
	"dis.func":         canCode,
	"dis.follow":       when(hasBranch, "the cursor is not on a branch or call with a target"),
	"dis.use":          canDisUse,
	"xref.list":        every(canCode, when(hasXrefs, "the xref scan has not finished yet")),
	"hood.list":        canCode,
	"hood.cart":        canHoodCart,
	"code.cart":        canCode,
	"code.mark":        inFunctionView,
	"code.find":        inFunctionView,
	"code.mask":        inFunctionView,
	"code.copy":        when(hasCodeSig, noFunction),
	"code.label":       canNewRule,
	"code.boiler":      when(hasBoiler, "no boilerplate was found in this file"),

	"wizard.publish":  wizOrLib(canPublish),
	"wizard.template": inWizard,
	"wizard.slot":     canRuleItem,
	"wizard.guard":    inWizard,
	"wizard.size":     inWizard,
	"wizard.n":        inWizard,
	"wizard.edit":     wizOrLib(inWizard),
	"wizard.save":     inWizard,
	"wizard.test":     wizOrLib(inWizard),
	"wizard.ref":      inWizard,
	"wizard.fork":     wizOrCart(inWizard),
	"wizard.text":     wizOrLib(inWizard),

	"library.group":     inLibrary,
	"library.test":      inLibrary,
	"library.unpublish": inLibrary,
	"library.toggle":    inLibrary,
	"library.save":      inLibrary,
	"library.update":    inLibrary,
	"library.version":   inLibrary,
	"library.wizard":    inLibrary,
	"library.discard":   inLibrary,
	"library.drawer":    when(onRules, noRulesPage),
	"library.text":      inLibrary,
	"rules.focus":       when(func(a *App, id layout.ID) bool { return onRules(a, id) || onSidePane(a, id) }, noRulesPage),

	"wizard.off":     canWizItem,
	"wizard.only":    canWizItem,
	"wizard.mod":     every(canRuleItem, when(wizTunableHere, "this item takes no string modifiers")),
	"wizard.unhand":  every(inWizard, when(wizHandHere, "the rule text is not hand-edited")),
	"wizard.incode":  every(inWizard, when(wizCodePattern, "only the code-pattern template has this")),
	"wizard.widen":   every(inWizard, when(wizOverfitHere, noOverfit)),
	"wizard.loosen":  every(inWizard, when(wizOverfitHere, noOverfit), when(wizBuildHere, "the rule takes no finder row as a condition")),
	"wizard.variant": wizMany,
	"wizard.pick":    wizMany,
	"wizard.drop":    wizMany,
	"wizard.rule":    when(rulesHere, noRules),
	"wizard.close":   when(rulesHere, noRules),
}

// canQueueStop: there is a fill to stop, or a folder to run again.
func canQueueStop(a *App, _ Args) (bool, string) {
	if a.fq.root == "" {
		return false, "no folder is queued (Open folder…, ctrl+w o)"
	}
	return true, ""
}

// canJobs: the jobs tray's commands want a job running (card C-2).
func canJobs(a *App, _ Args) (bool, string) {
	if len(a.jobs) == 0 {
		return false, "no jobs running"
	}
	return true, ""
}
