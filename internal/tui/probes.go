package tui

import (
	"context"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/cart"
	"staticbench/internal/evidence"
	"staticbench/internal/probe"
	"staticbench/internal/theme"
	cartview "staticbench/internal/tui/views/cart"
)

// Background prevalence probes.
// Every string, hex pattern and byte blob in a cart gets a
// probe (internal/probe); the Manager answers stored probes from index.db
// and measures new ones on its carousel, publishing probe.Update messages
// that become the Cart view's badges ("3 mal / 0 good · 41%
// scanned"). Until a probe has counts, a string shows its chaff verdict
// as the first guess. A probe the carousel finishes raises a quiet toast
// in the status bar.
//
// Wanting a probe starts an index.db lookup on the manager's goroutine,
// so it waits for the first frame like the cart's other open-time work
// (wantProbes does nothing before it). A blob's probe window is chosen
// off the UI goroutine (probeBlobMsg).

// Prober is the background probes: *probe.Manager.
type Prober interface {
	Start(ctx context.Context, publish func(tea.Msg))
	Want(probe.Spec)
	// Hold pauses the carousel until release is called (a wizard test).
	Hold() (release func())
	Close()
}

// probeBlobMsg is a blob's probe, its window chosen off the UI goroutine.
type probeBlobMsg struct {
	req  blobReq
	spec probe.Spec
	ok   bool
}

// blobReq names a blob span of a sample.
type blobReq struct {
	buf  evidence.BufferID
	span evidence.Span
}

// probeState is the App's view of the probes.
type probeState struct {
	svc    Prober
	stat   map[[32]byte]probe.Status
	wanted map[[32]byte]bool
	blobs  map[blobReq]*probe.Spec // nil value: window being chosen
	ver    uint64                  // bumps on every status change
	paused bool
	synced uint64 // bumps to make every tab resync (a blob's window landed)
}

func (p *probeState) init(svc Prober) {
	p.svc = svc
	p.stat = map[[32]byte]probe.Status{}
	p.wanted = map[[32]byte]bool{}
	p.blobs = map[blobReq]*probe.Spec{}
}

// probeItem names the item that asks, for probe.first_flag: "<sha256 prefix>/F-0007".
func probeItem(t *sampleTab, f evidence.CartID) string {
	return fmt.Sprintf("%.12s/%v", t.buf.ID.String(), f)
}

// wantProbes asks for the probes of every tab's cart items whose items
// changed since the last ask. It runs after every Update, from the first
// frame on; unchanged carts cost a version compare.
func (a *App) wantProbes() {
	if a.probes.svc == nil || !a.painted {
		return
	}
	for _, t := range a.allTabs() {
		a.probeSync(t)
	}
}

func (a *App) probeSync(t *sampleTab) {
	if t.buf == nil || t.provisional || t.cs.kase == nil {
		return
	}
	items := a.cartItems(t)
	cc := &t.cart
	if cc.probed && cc.probedVer == cc.stateVer && cc.probedSync == a.probes.synced {
		return
	}
	cc.probed, cc.probedVer, cc.probedSync = true, cc.stateVer, a.probes.synced
	cc.probeHash = map[evidence.CartID][32]byte{}
	for _, it := range items {
		if !probe.Probeable(it) {
			continue
		}
		asker := probeItem(t, it.ID)
		if it.Kind == cart.KindBlob {
			sp := *it.Span
			if !sp.Valid(int64(len(t.buf.Data))) {
				continue
			}
			req := blobReq{t.buf.ID, sp}
			spec, seen := a.probes.blobs[req]
			if spec != nil {
				cc.probeHash[it.ID] = spec.Hash
				a.wantProbe(*spec)
				continue
			}
			if seen {
				continue // being chosen
			}
			a.probes.blobs[req] = nil
			data := t.buf.Data[sp.Offset:min(sp.End(), sp.Offset+probe.MaxBlobScan)]
			a.queued = append(a.queued, func() tea.Msg {
				spec, ok := probe.ForBlob(data, asker)
				return probeBlobMsg{req: req, spec: spec, ok: ok}
			})
			continue
		}
		var ev *evidence.Evidence
		if t.ev != nil && it.Key != "" {
			if e, ok := t.ev.Key(it.Key); ok {
				ev = &e.Evidence
			}
		}
		if spec, ok := probe.ForItem(it, ev, asker); ok {
			cc.probeHash[it.ID] = spec.Hash
			a.wantProbe(spec)
		}
	}
}

func (a *App) wantProbe(s probe.Spec) {
	if a.probes.wanted[s.Hash] {
		return
	}
	a.probes.wanted[s.Hash] = true
	a.probes.svc.Want(s)
}

func (a *App) applyProbeBlob(m probeBlobMsg) {
	if !m.ok {
		return
	}
	spec := m.spec
	a.probes.blobs[m.req] = &spec
	a.probes.synced++
}

// applyProbe records a probe's status; a finished carousel probe raises
// the quiet toast, `F-0012 "\stager.dll": 3 mal / 0 good`.
func (a *App) applyProbe(m probe.Update) {
	a.probes.stat[m.Hash] = m.Status
	a.probes.ver++
	if !m.Toast {
		return
	}
	for _, t := range a.allTabs() {
		for f, h := range t.cart.probeHash {
			if h != m.Hash {
				continue
			}
			for _, it := range t.cart.items {
				if it.ID == f {
					a.status = fmt.Sprintf("%v %s: %s", f, probeLabel(it), toastCounts(m.Status))
					return
				}
			}
		}
	}
}

func toastCounts(s probe.Status) string {
	if s.State == probe.Done {
		return s.Counts()
	}
	return s.Badge()
}

// probeLabel is an item's text for the toast: a string quoted, else its
// short label.
func probeLabel(it cart.Item) string {
	s := strings.TrimSpace(strings.TrimPrefix(it.Short, it.Var))
	if it.Kind == cart.KindString {
		return `"` + s + `"`
	}
	return s
}

// itemBadge is a cart item's badge: its probe's counts, the chaff first
// guess for a string whose probe has none yet, or "".
func (a *App) itemBadge(t *sampleTab, it cart.Item) cartview.Badge {
	if !probe.Probeable(it) {
		return cartview.Badge{}
	}
	var st probe.Status
	have := false
	if h, ok := t.cart.probeHash[it.ID]; ok {
		st, have = a.probes.stat[h]
	}
	if have && st.State != probe.Queued && (st.State != probe.Running || st.Scanned > 0) {
		b := cartview.Badge{Text: st.Badge(), Role: probeRole(st)}
		if st.State == probe.Running && a.probes.paused {
			b.Text += " · paused"
		}
		return b
	}
	tail := ""
	if a.probes.svc != nil {
		tail = "probe queued"
		if have {
			tail = st.Badge()
		}
	}
	if it.Kind == cart.KindString && t.ev != nil {
		if e, ok := t.ev.Key(it.Key); ok && e.Chaff != nil {
			role := theme.Dim
			if e.Chaff.Chaff() {
				role = theme.Common
			}
			text := e.Chaff.String()
			if tail != "" {
				text += " · " + tail
			}
			return cartview.Badge{Text: text, Role: role}
		}
	}
	return cartview.Badge{Text: tail, Role: theme.Dim}
}

func probeRole(s probe.Status) theme.Role {
	switch {
	case s.State == probe.Failed || s.State == probe.Running:
		return theme.Dim
	case s.State == probe.Common:
		return theme.Common
	case s.Good > 0:
		return theme.Uncommon
	}
	return theme.Rare
}

// cartBadges are t's items' badges by cart item, rebuilt only when the items,
// a probe or a chaff verdict changed; ver changes with them.
func (a *App) cartBadges(t *sampleTab, items []cart.Item) (ver uint64, badges map[evidence.CartID]cartview.Badge) {
	if a.probes.svc == nil && !a.chaffOn {
		return 0, nil
	}
	cc := &t.cart
	key := badgeKey{state: cc.stateVer, probes: a.probes.ver}
	if t.ev != nil {
		key.chaff = t.ev.Changes().Chaff
	}
	if cc.badges != nil && key == cc.badgeKey {
		return cc.badgeVer, cc.badges
	}
	out := make(map[evidence.CartID]cartview.Badge, len(items))
	for _, it := range items {
		if b := a.itemBadge(t, it); b.Text != "" {
			out[it.ID] = b
		}
	}
	cc.badges, cc.badgeKey = out, key
	cc.badgeVer++
	return cc.badgeVer, out
}

// HoldProbes pauses the background probes until release is called; the
// wizard's corpus test holds them. Without probes it is a
// no-op.
func (a *App) HoldProbes() (release func()) {
	if a.probes.svc == nil {
		return func() {}
	}
	return a.probes.svc.Hold()
}

// ProbeStatus is the status of the probe of the active tab's cart item
// for cart item f (tests).
func (a *App) ProbeStatus(f evidence.CartID) (probe.Status, bool) {
	h, ok := a.cart.probeHash[f]
	if !ok {
		return probe.Status{}, false
	}
	st, ok := a.probes.stat[h]
	return st, ok
}

// CartBadge is the badge of the active tab's cart item f
// (tests).
func (a *App) CartBadge(f evidence.CartID) string {
	for _, it := range a.cartItems(a.sampleTab) {
		if it.ID == f {
			return a.itemBadge(a.sampleTab, it).Text
		}
	}
	return ""
}

// badgeKey is what a tab's badges were built from.
type badgeKey struct {
	state, probes uint64
	chaff         int // the store's chaff generation
}
