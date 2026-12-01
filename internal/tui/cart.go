package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/termsafe"
	"staticbench/internal/tui/layout"
	"staticbench/internal/tui/views"
	cartview "staticbench/internal/tui/views/cart"
	"staticbench/internal/tui/views/common"
	"staticbench/internal/tui/views/inspect"
	"staticbench/internal/tui/views/pivot"
	rulesview "staticbench/internal/tui/views/rules"
	wizview "staticbench/internal/tui/views/wizard"
)

// The detection cart.
// Every item of the sample's case is a cart item; internal/cart renders
// each one's YARA-X. c adds what is under the cursor to the cart and takes
// a cart item out again (deleted; ctrl+z puts it back); C, a click on the tray's
// "Cart N" and the palette open the Cart view; y copies an item's YARA-X
// (or what c would add, rendered without adding it).
//
// Two things are computed off the UI goroutine and fed back as messages:
// a selection item's region:sel:<sha256> key, hashed when the item enters
// the cart (selKeyMsg; the key is stored on the item, so it is hashed
// once per cart item), and an existing rule's source, read from its rule set
// (ruleSourceMsg). At open both are started after the first frame
// (whenPainted), so the cart adds nothing to it; the first frame's tray
// shows the cart's count, which is a loop over the case's cart items.

// Messages of the cart.
type (
	// selKeyMsg is a selection item's region:sel key.
	selKeyMsg struct {
		Buffer evidence.BufferID
		Item   evidence.CartID
		Span   evidence.Span
		Key    string
	}
	// ruleSourceMsg is an existing rule's source for a cart item.
	ruleSourceMsg struct {
		Key string
		Src cart.RuleSource
		Err error
	}
)

// RuleSourceFunc reads rule name of rule set set (rulesets.FindRule).
// It is called off the UI goroutine.
type RuleSourceFunc func(set, name string) (cart.RuleSource, error)

// ruleLoad is one rule source: loading, loaded or failed.
type ruleLoad struct {
	src     *cart.RuleSource
	pending bool
	err     string
}

// hashReq names a selection being hashed.
type hashReq struct {
	buf  evidence.BufferID
	item evidence.CartID
}

// cartCache is a tab's built items.
type cartCache struct {
	view     *cartview.View
	built    bool
	caseVer  uint64 // case version the items were built at
	evLen    int    // store size then: strings need their evidence
	ruleVer  uint64 // App.ruleVer then
	stateVer uint64 // bumps on every rebuild (the view's Ver)
	items    []cart.Item
	// Probes (probes.go): the items' probe hashes by cart item, as of
	// stateVer probedVer and probes.synced probedSync.
	probeHash  map[evidence.CartID][32]byte
	probed     bool
	probedVer  uint64
	probedSync uint64
	badges     map[evidence.CartID]cartview.Badge
	badgeKey   badgeKey
	badgeVer   uint64
	// used is how the rule in progress shown in the drawer uses the
	// items (rulespage.go), for that rule's rendering usedVer.
	used    map[evidence.CartID]cartview.Use
	usedVer uint64
}

// cartCount is the number of cart items: the tray's count, cheap
// enough for the first frame.
func (t *sampleTab) cartCount() int {
	n := 0
	if t.cs.kase != nil {
		n = len(t.cs.kase.Items)
	}
	return n
}

// cartEnv is what cart.Build reads for tab t.
func (a *App) cartEnv(t *sampleTab) cart.Env {
	env := cart.Env{Sample: t.buf.ID, Size: t.buf.Size}
	if t.ev != nil {
		env.Evidence = func(k string) (*evidence.Evidence, bool) {
			e, ok := t.ev.Key(k)
			if !ok {
				return nil, false
			}
			return &e.Evidence, true
		}
	}
	data := t.buf.Data
	env.Read = func(sp evidence.Span) ([]byte, bool) {
		if !sp.Valid(int64(len(data))) {
			return nil, false
		}
		return data[sp.Offset:sp.End()], true
	}
	if t.file != nil {
		env.Masked = a.maskSpan(t)
	}
	if a.ruleSource != nil {
		env.Rule = func(k string) (*cart.RuleSource, bool, string) {
			l := a.rules[k]
			if l == nil {
				return nil, true, ""
			}
			return l.src, l.pending, l.err
		}
	}
	return env
}

// cartItems are t's cart items, rebuilt when the case, the evidence or a
// rule source changes.
func (a *App) cartItems(t *sampleTab) []cart.Item {
	cc := &t.cart
	if t.buf == nil || t.cs.kase == nil {
		return nil
	}
	n := 0
	if t.ev != nil {
		n = t.ev.Len()
	}
	if cc.built && cc.caseVer == t.cs.ver && cc.evLen == n && cc.ruleVer == a.ruleVer {
		return cc.items
	}
	cc.items = cart.Build(t.cs.kase.Items, a.cartEnv(t))
	cc.built, cc.caseVer, cc.evLen, cc.ruleVer = true, t.cs.ver, n, a.ruleVer
	cc.stateVer++
	return cc.items
}

// cartState is the Cart view's state for t.
func (a *App) cartState(t *sampleTab) cartview.State {
	items := a.cartItems(t)
	st := cartview.State{Ver: t.cart.stateVer, Items: items, Sample: a.ruleFrom(t)}
	st.BadgeVer, st.Badges = a.cartBadges(t, items)
	st.Rule, st.RuleVer = a.cartRule(t)
	switch {
	case t.provisional:
		st.Note = "hashing… the cart waits for the sha256"
	case !t.cs.ready:
		st.Note = "loading case…"
	case t.cs.noSave != "":
		st.Note = t.cs.noSave
	}
	return st
}

// cartSync starts what t's cart items wait for: the region:sel key of
// every selection item without one. It only queues commands.
func (a *App) cartSync(t *sampleTab) {
	if t.buf == nil || t.provisional || t.cs.kase == nil {
		return
	}
	for i := range t.cs.kase.Items {
		f := &t.cs.kase.Items[i]
		if f.Key == "" && f.Span != nil && f.Span.BufferID == t.buf.ID && f.Span.Valid(int64(len(t.buf.Data))) {
			req := hashReq{t.buf.ID, f.ID}
			if a.hashing[req] {
				continue
			}
			a.hashing[req] = true
			sp := *f.Span
			data := t.buf.Data[sp.Offset:sp.End()]
			a.queued = append(a.queued, func() tea.Msg {
				return selKeyMsg{Buffer: req.buf, Item: req.item, Span: sp, Key: evidence.SelectionKey(data).String()}
			})
		}
	}
}

// loadRule starts reading an existing rule's source once.
func (a *App) loadRule(key string) {
	if a.ruleSource == nil || !strings.HasPrefix(key, "yara:") || a.rules[key] != nil {
		return
	}
	k, err := evidence.ParseKey(key)
	if err != nil {
		return
	}
	a.rules[key] = &ruleLoad{pending: true}
	read := a.ruleSource
	a.queued = append(a.queued, func() tea.Msg {
		src, err := read(k.Ruleset, k.Name)
		return ruleSourceMsg{Key: key, Src: src, Err: err}
	})
}

// applySelKey stores a hashed selection's key on its cart item, if the item
// still covers that span without a key.
func (a *App) applySelKey(m selKeyMsg) {
	delete(a.hashing, hashReq{m.Buffer, m.Item})
	t := a.tabWith(m.Buffer)
	if t == nil || t.cs.kase == nil {
		return
	}
	f, ok := t.cs.kase.Item(m.Item)
	if !ok || f.Key != "" || f.Span == nil || *f.Span != m.Span {
		return
	}
	f.Key = m.Key
	a.caseChanged(t)
}

func (a *App) applyRuleSource(m ruleSourceMsg) {
	l := &ruleLoad{}
	if m.Err != nil {
		l.err = "rule source: " + m.Err.Error()
	} else {
		src := m.Src
		l.src = &src
	}
	a.rules[m.Key] = l
	a.ruleVer++
}

// showCart shows the Rules page with the keys in the cart
// (rulespage.go).
func (a *App) showCart() {
	if t := a.sampleTab; t == nil || t.buf == nil {
		return
	}
	a.showRules(rulesview.Cart)
}

// --- commands ---

// cartBuiltData adds, for a built string just put in the cart by its
// key, the bytes of it the code takes from the file's data: the string's
// own item is its instructions, and one pattern cannot hold both
// (cart.BuiltData). Each is an item on the key
// with that span; one in the cart already stays. It returns the items
// added. The caller says the case changed.
func (a *App) cartBuiltData(t *sampleTab, key string) []evidence.CartID {
	if t == nil || t.ev == nil || t.cs.kase == nil {
		return nil
	}
	e, ok := t.ev.Key(key)
	if !ok {
		return nil
	}
	var ids []evidence.CartID
	for _, sp := range cart.BuiltData(&e.Evidence, a.cartEnv(t)) {
		if _, found := t.cs.kase.Find(key, &sp); found {
			continue
		}
		ids = append(ids, t.cs.kase.Add(evidence.CartItem{Key: key, Span: &sp}, a.now()).ID)
	}
	return ids
}

// idList is "F-0004" or "F-0004, F-0005".
func idList(ids []evidence.CartID) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = id.String()
	}
	return strings.Join(s, ", ")
}

// noRuleInCart is what c says on a YARA-X rule's match: the cart holds
// what a rule is written from, and a rule that exists is read and worked
// on in Rules.
const noRuleInCart = "a rule's match does not go in the cart: g G shows the rule in Rules (g e there works on a copy)"

// yaraKey reports whether key is a YARA-X rule's match.
func yaraKey(key string) bool {
	k, err := evidence.ParseKey(key)
	return key != "" && err == nil && k.Kind == evidence.KindYaraRule
}

// cmdCartToggle is c: what is under the cursor goes into the cart, or,
// when it is in it already, is taken out (ctrl+z puts it back).
func (a *App) cmdCartToggle(args Args) tea.Cmd {
	if cv, isCommon := a.panels[a.target(args)].view().(*common.View); isCommon {
		return a.finderToCart(cv, args) // the finder's rows, with their samples pinned
	}
	if a.agentView(args) { // a hypothesis of the Agent page
		if j, ok := a.cursorHyp(args); ok {
			return a.hypCart(j)
		}
		a.status = "c carts a hypothesis: put the cursor on one (H1, H2…)"
		return nil
	}
	if !a.caseReady() {
		return nil
	}
	if _, keys := a.marksOf(args); keys != nil {
		return a.cartMarked(keys) // every marked row
	}
	c := a.cs.kase
	var f *evidence.CartItem
	if _, isFP := a.panels[a.target(args)].view().(views.CartPicker); isFP {
		var ok bool
		if f, ok = a.cartItemAt(args); !ok {
			return nil
		}
	} else {
		key, span, ok := a.cursorTarget(args)
		if !ok {
			return nil
		}
		if span != nil && span.BufferID != a.buf.ID {
			a.status = "a sample is not detection content"
			return nil
		}
		if yaraKey(key) {
			a.status = noRuleInCart
			return nil
		}
		if g, found := c.Find(key, span); found {
			f = g
		} else {
			f = c.Add(evidence.CartItem{Key: key, Span: span}, a.now())
			id, label := f.ID, a.targetLabel(f) // f moves when more are added
			a.status = fmt.Sprintf("%v added to the cart: %s (C lists it)", id, label)
			if span == nil {
				if ids := a.cartBuiltData(a.sampleTab, key); len(ids) > 0 {
					a.status = fmt.Sprintf("%v added to the cart: %s, its instructions · %s: the bytes of it they take from the file's data (C lists them)",
						id, label, idList(ids))
				}
			}
			a.caseChanged(a.sampleTab)
			return nil
		}
	}
	a.cartTakeOut(f)
	return nil
}

func (a *App) cmdCartList(Args) tea.Cmd {
	if a.buf == nil {
		a.status = "no sample open"
		return nil
	}
	a.showCart() // the keys are the cart's: the Cart pane, or the page's cart part
	a.status = fmt.Sprintf("cart: %d items · c takes one out · ] c its clause in the rule · y copies its YARA-X · Enter jumps · W a rule from them", a.cartCount())
	return nil
}

// cmdCartCopy is y: the YARA-X of the cart item under the cursor, of the
// Cart's cursor, or of what c would add here.
func (a *App) cmdCartCopy(args Args) tea.Cmd {
	if a.buf == nil {
		a.status = "no sample open"
		return nil
	}
	if cv, isCommon := a.panels[a.target(args)].view().(*common.View); isCommon {
		return a.finderCopy(cv, args)
	}
	if _, keys := a.marksOf(args); keys != nil {
		return a.copyMarkedYara(keys) // every marked row
	}
	var it cart.Item
	var ok bool
	switch v := a.panels[a.target(args)].view().(type) {
	case *wizview.View:
		// The wizard has no items of its own: y copies the rule.
		if a.wizTab().wiz.draft == nil {
			return nil
		}
		a.status = "copied rule " + a.wizTab().wiz.r.Name + " (it compiles against the prelude; export --standalone adds imports)"
		return a.clip(a.wizTab().wiz.r.Text)
	case *cartview.View:
		if args.Point {
			v.MoveTo(views.Point{X: args.X, Y: args.Y})
		}
		if it, ok = v.CursorCartItem(); !ok {
			a.status = "no cart item under the cursor"
			return nil
		}
	case views.CartPicker:
		f, found := a.cartItemAt(args)
		if !found {
			return nil
		}
		it, ok = a.renderItem(*f)
	default:
		key, span, found := a.cursorTarget(args)
		if !found {
			return nil
		}
		it, ok = a.renderItem(evidence.CartItem{Key: key, Span: span})
	}
	switch {
	case !ok:
		return nil
	case it.Pending == "hashing…":
		a.status = "a blob over 256 bytes is hashed when it enters the cart: c adds it"
		return nil
	case it.Pending != "":
		a.status = "not ready: " + it.Pending
		return nil
	case it.Problem != "":
		a.status = "no YARA-X: " + it.Problem
		return nil
	}
	first, _, _ := strings.Cut(it.Snippet, "\n")
	if it.Kind == cart.KindRule {
		first = "rule " + it.Short
	}
	a.status = "copied " + ansi.Truncate(first, 60, "…")
	return a.clip(it.Snippet)
}

// renderItem renders one item as the cart would, in the cart or not.
func (a *App) renderItem(f evidence.CartItem) (cart.Item, bool) {
	if f.ID == 0 {
		f.ID = 1
	}
	items := cart.Build([]evidence.CartItem{f}, a.cartEnv(a.sampleTab))
	if len(items) == 0 {
		a.status = "nothing to render"
		return cart.Item{}, false
	}
	if items[0].Kind == cart.KindRule && items[0].Pending != "" {
		a.loadRule(f.Key) // a rule not in the cart: loaded for the next y
	}
	return items[0], true
}

// --- menus ---

// inCartHere: the object under the cursor is a cart item.
func inCartHere(a *App, id layout.ID) bool {
	if !canCart(a, id) || !hasCart(a, id) {
		return false
	}
	st := a.status
	_, ok := a.cartItemAt(Args{Panel: id})
	a.status = st
	return ok
}

// CartItems reports the active tab's cart (tests).
func (a *App) CartItems() []cart.Item { return a.cartItems(a.sampleTab) }

// CartView is the active tab's Cart view, nil until C opens it (tests).
func (a *App) CartView() *cartview.View { return a.cartOf(a.sampleTab) }

// --- the items' labels and keys ---

// targetLabel names what an item points at, for the list and status.
func (t *sampleTab) targetLabel(f *evidence.CartItem) string {
	label := t.keyLabel(f.Key)
	if f.Span == nil {
		return cmp.Or(label, "?")
	}
	sp := f.Span
	if t.buf == nil || sp.BufferID != t.buf.ID {
		return "sample " + pivot.ShortHash(sp.BufferID)
	}
	where := fmt.Sprintf("@%#x+%d", sp.Offset, sp.Length)
	if label == "" {
		return where
	}
	if sp.Label != "" {
		where = sp.Label + where
	}
	return label + " " + where
}

// keyLabel is an evidence key as lists show it: a string's text in
// quotes (its key is a hash), anything else as is.
func (t *sampleTab) keyLabel(key string) string {
	if evidence.IsSelectionKey(key) {
		return "" // the cart's key for a selection: the span says where
	}
	if key != "" && t.ev != nil {
		if e, ok := t.ev.Key(key); ok && e.Kind == evidence.KindString {
			return `"` + termsafe.Line(e.Value) + `"` // its hidden characters shown
		}
	}
	return termsafe.Line(key) // a key keeps a value's C1 and bidi controls
}

// cartKeys maps each key that has an item to the items' indexes in the
// case's list, rebuilt when the case changes.
func (t *sampleTab) cartKeys() map[string][]int {
	cs := &t.cs
	if cs.keys != nil && cs.keysVer == cs.ver {
		return cs.keys
	}
	cs.keys, cs.keysVer = map[string][]int{}, cs.ver
	if c := cs.kase; c != nil {
		for i := range c.Items {
			if k := c.Items[i].Key; k != "" {
				cs.keys[k] = append(cs.keys[k], i)
			}
		}
	}
	return cs.keys
}

// carted reports whether a key has an item (the Evidence panel's "●";
// the `carted` profile field reads the same case).
func (t *sampleTab) carted(key string) bool {
	if t.cs.kase == nil {
		return false
	}
	return len(t.cartKeys()[key]) > 0
}

// keyItems are the Inspector's lines for key's items.
func (t *sampleTab) keyItems(key string) []string {
	if t.cs.kase == nil || key == "" {
		return nil
	}
	var out []string
	for _, i := range t.cartKeys()[key] {
		f := &t.cs.kase.Items[i]
		s := f.ID.String()
		if f.Span != nil {
			s += fmt.Sprintf(" @%#x", f.Span.Offset)
		}
		if f.Note != "" {
			s += " · " + f.Note
		}
		out = append(out, s)
	}
	return out
}

// --- what c adds ---

// cursorTarget is what c adds from the target view: an evidence key, a span,
// or both. ok is false (with a.status saying why) when there is nothing.
func (a *App) cursorTarget(args Args) (key string, span *evidence.Span, ok bool) {
	v := a.panels[a.target(args)].view()
	pt := views.Point{X: args.X, Y: args.Y}
	if _, isCart := v.(views.CartPicker); isCart {
		a.status = "already in the cart: e edits its note"
		return "", nil, false
	}
	if mp, isMP := v.(views.MatchPicker); isMP {
		var i int
		var hit bool
		if args.Point {
			i, hit = mp.MatchAt(pt)
		} else {
			i, hit = mp.CursorMatch()
		}
		if ms := a.selMatches(); hit && i < len(ms) && !ms[i].Target {
			sp := ms[i].Span
			return a.sel.key, &sp, true
		}
	}
	if id, hit, isSP := a.pickSample(args); isSP && hit {
		return "", &evidence.Span{BufferID: id, Label: "sample"}, true // the whole of that sample
	}
	if s, isHex := v.(views.Seeker); isHex {
		loc, _ := s.(views.Locator)
		var off, n int64
		var got bool
		if args.Point {
			off, n, got = loc.SpanAt(pt)
		} else {
			off, n, got = loc.CursorSpan()
		}
		if !got {
			return "", nil, false
		}
		label := "byte"
		if n > 1 {
			label = "selection"
		}
		return "", &evidence.Span{BufferID: a.buf.ID, Offset: off, Length: n, Label: label}, true
	}
	if ec, isEC := v.(views.EvidenceCursor); isEC {
		if nav, isNav := v.(views.Navigator); isNav && args.Point && !nav.MoveTo(pt) {
			return "", nil, false
		}
		if k, has := ec.CursorKey(); has {
			return k, nil, true
		}
	}
	if in, isIn := v.(views.Inspectable); isIn {
		if nav, isNav := v.(views.Navigator); isNav && args.Point {
			nav.MoveTo(pt)
		}
		if k, has := in.InspectKey(); has {
			return k, nil, true
		}
	}
	if loc, isLoc := v.(views.Locator); isLoc { // a Structure node with bytes and no key
		if off, n, got := loc.CursorSpan(); got && n > 0 {
			return "", &evidence.Span{BufferID: a.buf.ID, Offset: off, Length: n, Label: "struct"}, true
		}
	}
	if e := a.selEntry(); e != nil && a.target(args) == PanelInspector {
		return e.Key, nil, true
	}
	a.status = "nothing to add to the cart here"
	return "", nil, false
}

// cartItemAt is the item an item command (e, D) acts on: Args.Item, the
// Cart's cursor (or the row clicked), or the item on what c would add.
func (a *App) cartItemAt(args Args) (*evidence.CartItem, bool) {
	if a.buf == nil || a.cs.kase == nil {
		a.status = "the cart is empty"
		return nil, false
	}
	c := a.cs.kase
	if args.Item != 0 {
		f, ok := c.Item(args.Item)
		if !ok {
			a.status = fmt.Sprintf("no cart item %v", args.Item)
		}
		return f, ok
	}
	if fp, ok := a.panels[a.target(args)].view().(views.CartPicker); ok {
		var it views.CartRef
		var hit bool
		if args.Point {
			it, hit = fp.ItemAt(views.Point{X: args.X, Y: args.Y})
		} else {
			it, hit = fp.CursorItem()
		}
		if !hit || it.ID == 0 {
			a.status = "no cart item under the cursor"
			return nil, false
		}
		return c.Item(it.ID)
	}
	st := a.status
	key, span, ok := a.cursorTarget(args)
	a.status = st
	if ok {
		if f, found := c.Find(key, span); found {
			return f, true
		}
		if key != "" {
			for i := range c.Items {
				if c.Items[i].Key == key {
					return &c.Items[i], true
				}
			}
		}
		if span != nil && span.BufferID == a.buf.ID { // a span item the cursor is inside
			for i := range c.Items {
				if fs := c.Items[i].Span; fs != nil && fs.BufferID == span.BufferID && span.Offset >= fs.Offset && span.Offset < fs.Offset+max(fs.Length, 1) {
					return &c.Items[i], true
				}
			}
		}
	}
	a.status = "this is not in the cart (c adds it)"
	return nil, false
}

// cmdCartNote is e: the note of the cart item under the cursor.
func (a *App) cmdCartNote(args Args) tea.Cmd {
	if f, ok := a.cartItemAt(args); ok {
		a.openEditor(f.ID)
	}
	return nil
}

// cmdCartRemove is D: the cart item under the cursor is taken out, as c
// on it does.
func (a *App) cmdCartRemove(args Args) tea.Cmd {
	if _, keys := a.marksOf(args); keys != nil && a.caseReady() {
		return a.uncartMarked(keys) // every marked row that is in the cart
	}
	if f, ok := a.cartItemAt(args); ok {
		a.cartTakeOut(f)
	}
	return nil
}

// cartTakeOut deletes a cart item; ctrl+z puts it back as it was.
func (a *App) cartTakeOut(f *evidence.CartItem) {
	c, id := a.cs.kase, f.ID
	was, at := *f, slices.IndexFunc(c.Items, func(g evidence.CartItem) bool { return g.ID == id })
	if !c.Remove(id, a.now()) {
		return
	}
	a.caseChanged(a.sampleTab)
	if a.editor != nil && a.editor.id == id {
		a.editor = nil
	}
	a.status = fmt.Sprintf("%v out of the cart", id)
	a.pushUndo(a.sampleTab, undoEntry{kind: undoCart, label: fmt.Sprintf("take-out of %v", id), item: was, at: at})
}

// jumpCartItem goes to a cart item's target: its span in this sample
// (selecting a carted selection), its evidence's first match (or the
// match it names), or, for a span in another buffer, that sample,
// opened in place.
func (a *App) jumpCartItem(id evidence.CartID) tea.Cmd {
	if a.cs.kase == nil {
		a.status = "the cart is empty"
		return nil
	}
	f, ok := a.cs.kase.Item(id)
	if !ok {
		a.status = fmt.Sprintf("no cart item %v", id)
		return nil
	}
	if sp := f.Span; sp != nil && sp.BufferID != a.buf.ID {
		return a.openSample(sp.BufferID, false)
	}
	// A region, or a span item (a selection), lands on its Structure row:
	// byte ranges have one home. Enter there goes to the bytes.
	// The hex cursor is put on the bytes too, so Hex is one key away.
	if isRegionKey(f.Key) || f.Key == "" && f.Span != nil {
		if sp := f.Span; sp != nil {
			a.jumpHex(sp.Offset, max(sp.Length, 1))
		}
		if a.showRegion(f.Key, f.Span) {
			a.status = fmt.Sprintf("%v → %s (its Structures row; 1 shows the bytes in Hex)", f.ID, a.targetLabel(f))
			return nil
		}
	}
	if f.Key != "" && !evidence.IsSelectionKey(f.Key) {
		if a.ev == nil {
			a.status = "no evidence yet"
			return nil
		}
		if _, has := a.ev.Key(f.Key); !has {
			a.status = fmt.Sprintf("%v: %s is not in this sample's evidence (yet)", f.ID, f.Key)
			return nil
		}
		if a.evPanel != nil {
			a.evPanel.SelectKey(f.Key)
		}
		if f.Span == nil {
			a.jumpEvidence(f.Key)
			a.status = fmt.Sprintf("%v → %s", f.ID, cmp.Or(a.status, f.Key))
			return nil
		}
		a.selectKey(f.Key)
		if i := slices.IndexFunc(a.selMatches(), func(m inspect.Match) bool { return m.Span == *f.Span }); i >= 0 {
			a.gotoMatch(i)
			a.status = fmt.Sprintf("%v → %s", f.ID, a.status)
			return nil
		}
	}
	if sp := f.Span; sp != nil {
		a.jumpHex(sp.Offset, max(sp.Length, 1))
		a.status = fmt.Sprintf("%v → %s", f.ID, a.targetLabel(f))
	}
	return nil
}

// --- menus ---

func hasCart(a *App, _ layout.ID) bool { return a.cs.kase != nil && len(a.cs.kase.Items) > 0 }

func canCart(a *App, _ layout.ID) bool { return a.buf != nil && !a.provisional && a.cs.ready }

// CaseItems reports the active tab's cart items as the case keeps them (tests).
func (a *App) CaseItems() []evidence.CartItem {
	if a.cs.kase == nil {
		return nil
	}
	return a.cs.kase.Items
}
