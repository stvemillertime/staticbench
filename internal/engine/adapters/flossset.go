package adapters

import (
	"slices"
	"strconv"
	"sync"
	"time"

	"staticbench/internal/engine"
)

// FLOSSSet is the FLOSS installs that are switched on:
// each is an adapter in a slot of its own
// (floss.<install>), so every install that covers a file runs on it, and
// each result is cached on its own. Settings switches an install on or
// off, or changes how the installs run, with Use while the app runs: a
// slot comes and goes in the router as an engine plugin's does.
type FLOSSSet struct {
	mu     sync.Mutex
	router *engine.Router
	by     map[string]*FLOSS // by source
	order  []string
}

// NewFLOSSSet is the set of installs opts name, in that order.
func NewFLOSSSet(opts ...FLOSSOptions) *FLOSSSet {
	s := &FLOSSSet{by: map[string]*FLOSS{}}
	s.Use(opts)
	return s
}

// Bind registers the installs' slots with r, and keeps r for Use.
func (s *FLOSSSet) Bind(r *engine.Router) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.router = r
	for _, n := range s.order {
		if err := r.Register(s.by[n]); err != nil {
			return err
		}
	}
	return nil
}

// Use makes opts the installs that are on. One that is on already keeps
// its adapter (and what it probed) and takes the new options; a new one
// gets a slot, and one no longer named loses its own. Two installs whose
// names make the same source are told apart ("-2"). It does no I/O.
func (s *FLOSSSet) Use(opts []FLOSSOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var order []string
	for _, o := range opts {
		o = normFLOSS(o)
		base := o.Name
		for i := 2; slices.Contains(order, o.Name); i++ {
			o.Name = base + "-" + strconv.Itoa(i)
		}
		order = append(order, o.Name)
		if f, ok := s.by[o.Name]; ok {
			f.Use(o)
			continue
		}
		f := NewFLOSS(o)
		s.by[o.Name] = f
		if s.router != nil {
			_ = s.router.Register(f) // a name FLOSSSource made, once: it registers
		}
	}
	for _, n := range s.order {
		if !slices.Contains(order, n) {
			if s.router != nil {
				s.router.Remove(FLOSSSlot(n))
			}
			delete(s.by, n)
		}
	}
	s.order = order
}

// Installs are the adapters of the installs that are on, in order.
func (s *FLOSSSet) Installs() []*FLOSS {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*FLOSS, len(s.order))
	for i, n := range s.order {
		out[i] = s.by[n]
	}
	return out
}

// Probe probes every install: what each covers is known after it. It
// runs the executables: call it off the UI goroutine.
func (s *FLOSSSet) Probe() {
	for _, f := range s.Installs() {
		f.Probe()
	}
}

// Timeout is the longest time limit an install has, 0 with none on.
func (s *FLOSSSet) Timeout() time.Duration {
	var d time.Duration
	for _, f := range s.Installs() {
		d = max(d, f.Options().Timeout)
	}
	return d
}
