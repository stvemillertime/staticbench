package adapters

import (
	"staticbench/internal/engine"
	"staticbench/internal/engine/yarax"
)

// Default returns the M1 router: the YARA-X rules adapter over sets (prod
// when none are named), the features adapter over mo (nil: native parsers
// only), capa declared but not enabled, so every buffer shows
// "capa: not enabled" (M1 decision 2), the strings slot (strx, every
// buffer), and fl, a FLOSS install, in a slot of its own (floss.<name>)
// for what it covers (flogg: every buffer; upstream FLOSS: x86/x64 PE,
// ELF and shellcode). With fl nil no FLOSS runs. A pool with several
// installs binds a FLOSSSet to the router instead.
func Default(rs *engine.RuleSets, mo yarax.ModuleOutput, fl *FLOSS, sets ...string) (*engine.Router, error) {
	return DefaultWith(FeatureOptions{}, rs, mo, fl, sets...)
}

// DefaultWith is Default with the features adapter's options (what
// config.toml's [similarity] says).
func DefaultWith(fo FeatureOptions, rs *engine.RuleSets, mo yarax.ModuleOutput, fl *FLOSS, sets ...string) (*engine.Router, error) {
	return DefaultRouter(fo, NewRules(rs, sets...), mo, fl)
}

// DefaultRouter is DefaultWith over a rules adapter the caller keeps, so
// it can change the sets scanned while the router runs (Rules.Use).
func DefaultRouter(fo FeatureOptions, rules *Rules, mo yarax.ModuleOutput, fl *FLOSS) (*engine.Router, error) {
	r := engine.NewRouter()
	if err := r.Register(rules); err != nil {
		return nil, err
	}
	if err := r.Register(NewFeatures(mo, fo)); err != nil {
		return nil, err
	}
	if err := r.Disable(SlotCapa); err != nil {
		return nil, err
	}
	// strx before any FLOSS: a store is given the slots' batches in this
	// order, and a string's first source is the first to send it.
	if err := r.Register(NewStrx()); err != nil {
		return nil, err
	}
	if fl != nil {
		if err := r.Register(fl); err != nil {
			return nil, err
		}
	}
	return r, nil
}
