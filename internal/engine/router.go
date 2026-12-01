package engine

import (
	"fmt"
	"slices"
	"sync"

	"staticbench/internal/evidence"
)

// Route is the router's answer for one slot: the adapter to run, or the gap
// to show instead.
type Route struct {
	Slot   string
	Engine Engine        // nil when Gap is set
	Gap    *evidence.Gap // unsupported or not enabled
	// Passed are the adapters that covered the buffer and were passed
	// over (Hints.Pass), in priority order.
	Passed []string
}

// Router picks adapters by format and architecture.
// Several adapters may be registered for one slot; the first registered
// that covers a buffer wins, so register the specialist (FLOSS for x86 PE)
// before the generalist (native strings for everything). A slot can also
// be declared but not enabled, which routes to a "not enabled" gap rather
// than to nothing. Router is safe for concurrent use.
type Router struct {
	mu    sync.RWMutex
	slots []string            // in registration order
	by    map[string][]Engine // slot -> adapters in priority order
	off   map[string]bool     // declared, not enabled
}

// NewRouter returns an empty router.
func NewRouter() *Router {
	return &Router{by: map[string][]Engine{}, off: map[string]bool{}}
}

func (r *Router) addSlot(slot string) {
	if !slices.Contains(r.slots, slot) {
		r.slots = append(r.slots, slot)
	}
}

// Register adds an adapter to its slot, after the ones already there.
// Registering an adapter for a disabled slot enables it.
func (r *Router) Register(e Engine) error {
	in := e.Info()
	if err := validName(in.Slot); err != nil {
		return err
	}
	if err := validName(in.Name); err != nil {
		return err
	}
	if in.Version == "" {
		return fmt.Errorf("engine: %s/%s has no version", in.Slot, in.Name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range r.by[in.Slot] {
		if o.Info().Name == in.Name {
			return fmt.Errorf("engine: %s/%s registered twice", in.Slot, in.Name)
		}
	}
	r.addSlot(in.Slot)
	r.by[in.Slot] = append(r.by[in.Slot], e)
	delete(r.off, in.Slot)
	return nil
}

// Disable declares slot as known but not enabled: buffers get a
// "<slot>: not enabled" gap, as M1 does for capa (M1 decision 2).
func (r *Router) Disable(slot string) error {
	if err := validName(slot); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addSlot(slot)
	r.off[slot] = true
	return nil
}

// Remove takes a slot out, with its adapters: buffers routed from then on
// have no row for it. Runs that already started go on. It reports whether
// the slot was there. Plugin engines come and go this way as they are
// switched on and off (internal/plugin/engines).
func (r *Router) Remove(slot string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.Index(r.slots, slot)
	if i < 0 {
		return false
	}
	r.slots = slices.Delete(r.slots, i, i+1)
	delete(r.by, slot)
	delete(r.off, slot)
	return true
}

// Slots lists the declared slots in registration order.
func (r *Router) Slots() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.slots)
}

// Route picks the adapter for one slot. It returns false for an undeclared
// slot.
func (r *Router) Route(slot string, f evidence.FormatInfo) (Route, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.route(slot, f, nil)
}

func (r *Router) route(slot string, f evidence.FormatInfo, pass []string) (Route, bool) {
	if !slices.Contains(r.slots, slot) {
		return Route{}, false
	}
	if r.off[slot] {
		return Route{Slot: slot, Gap: &evidence.Gap{Engine: slot, Reason: evidence.GapNotEnabled}}, true
	}
	var passed []string
	for _, e := range r.by[slot] {
		in := e.Info()
		if !in.Cover.Covers(f) {
			continue
		}
		if slices.Contains(pass, in.Name) {
			passed = append(passed, in.Name)
			continue
		}
		return Route{Slot: slot, Engine: e, Passed: passed}, true
	}
	return Route{Slot: slot, Gap: &evidence.Gap{Engine: slot, Reason: evidence.GapUnsupported, Detail: Describe(f)}, Passed: passed}, true
}

// Plan routes every declared slot, in registration order.
func (r *Router) Plan(f evidence.FormatInfo) []Route { return r.PlanFor(f, nil) }

// PlanFor is Plan passing over the adapters named in pass (Hints.Pass).
func (r *Router) PlanFor(f evidence.FormatInfo, pass []string) []Route {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Route, 0, len(r.slots))
	for _, s := range r.slots {
		rt, _ := r.route(s, f, pass)
		out = append(out, rt)
	}
	return out
}

// Map is a copy of r with every adapter replaced by fn(adapter), in the
// same slots and order, the disabled slots kept: the batch commands' run
// of the TUI's router with the YARA-X adapters in the scan worker
// (internal/worker). fn must keep each adapter's Info.
func (r *Router) Map(fn func(Engine) Engine) *Router {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := &Router{slots: slices.Clone(r.slots), by: make(map[string][]Engine, len(r.by)), off: make(map[string]bool, len(r.off))}
	for slot, es := range r.by {
		m := make([]Engine, len(es))
		for i, e := range es {
			m[i] = fn(e)
		}
		out.by[slot] = m
	}
	for slot, v := range r.off {
		out.off[slot] = v
	}
	return out
}
