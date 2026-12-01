// Package adapters holds the engine adapters that fill the engine slots:
// the YARA-X rules
// adapter (slot "yara-x"), the module-features adapter (slot "features"),
// and the strings adapters (slot "strings": FLOSS for what its install covers,
// native strx for the rest). Default wires them into a
// router with capa declared but not enabled (M1 decision 2).
//
// They live here rather than in internal/engine/yarax because rulesets
// imports yarax (for yarax.Version) and engine imports rulesets, so yarax
// cannot import engine.
package adapters

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"staticbench/internal/engine"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/rulesets"
)

// Slot names.
const (
	SlotYara     = "yara-x"
	SlotFeatures = "features"
	SlotCapa     = "capa"
)

// MaxSpansPerPattern caps the spans one pattern contributes to its child
// Evidence. A pattern that matches more often keeps its first matches and
// records the total in the child's Meta["matches"]. The scanner pool stops
// at rulesets.DefaultMaxMatchesPerPattern, so a total that reaches it is a
// floor.
const MaxSpansPerPattern = 4096

// Rules is the YARA-X rules adapter: it scans a buffer with one or more
// rule sets held by engine.RuleSets (prod by default) through their
// scanner pools and emits one KindYaraRule Evidence per matching rule.
type Rules struct {
	sets *engine.RuleSets
	mu   sync.Mutex
	use  []string
}

// Use changes the sets scanned, in order; none means prod. A scan under
// way finishes with the sets it started with; the next file opened is
// scanned with these (the Settings screen turns sets on
// and off).
func (r *Rules) Use(names ...string) {
	if len(names) == 0 {
		names = []string{rulesets.ProdName}
	}
	r.mu.Lock()
	r.use = slices.Clone(names)
	r.mu.Unlock()
}

// Sets is the sets scanned now.
func (r *Rules) Sets() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.use)
}

// NewRules scans with the named sets, in order; none means prod.
func NewRules(sets *engine.RuleSets, names ...string) *Rules {
	if len(names) == 0 {
		names = []string{rulesets.ProdName}
	}
	return &Rules{sets: sets, use: names}
}

// Info implements engine.Engine. Rules cover every format: a rule set
// guards itself with is_pe and friends.
func (r *Rules) Info() engine.Info {
	return engine.Info{Slot: SlotYara, Name: "yara-x", Version: yarax.Version}
}

// Config implements engine.Engine: "<set>=<compiled_hash>" for each set,
// comma-separated. Loading a set the first time (cache load or compile)
// happens here, inside the job. A set that fails to load gives
// "<set>=!error", which keys nothing useful, and Run then fails, so
// nothing is cached under it.
func (r *Rules) Config() string {
	use := r.Sets()
	parts := make([]string, len(use))
	for i, name := range use {
		ls, err := r.sets.Get(context.Background(), name)
		if err != nil {
			parts[i] = name + "=!error"
			continue
		}
		parts[i] = name + "=" + ls.Hash()
	}
	return strings.Join(parts, ",")
}

// Run implements engine.Engine: one batch per rule set.
func (r *Rules) Run(ctx context.Context, buf *evidence.Buffer, _ engine.Hints, emit engine.Emit) error {
	for _, name := range r.Sets() {
		ls, err := r.sets.Get(ctx, name)
		if err != nil {
			return fmt.Errorf("yara-x: rule set %s: %w", name, err)
		}
		ms, err := ls.Pool.ScanMatches(ctx, buf.Data)
		if err != nil {
			return fmt.Errorf("yara-x: scan with %s: %w", name, err)
		}
		ev := make([]evidence.Evidence, 0, len(ms))
		for i := range ms {
			e, err := RuleEvidence(buf.ID, &ms[i])
			if err != nil {
				return err
			}
			ev = append(ev, e)
		}
		if err := emit(engine.Batch{Evidence: ev}); err != nil {
			return err
		}
	}
	return nil
}

// Loaded is the named sets the adapter scans with, loaded (rule sets
// load on first use), in order: what the scan worker is given to scan
// with (internal/worker).
func (r *Rules) Loaded(ctx context.Context) ([]*engine.LoadedSet, error) {
	use := r.Sets()
	out := make([]*engine.LoadedSet, len(use))
	for i, name := range use {
		ls, err := r.sets.Get(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("yara-x: rule set %s: %w", name, err)
		}
		out[i] = ls
	}
	return out, nil
}

// RuleEvidence converts one match. The rule's namespace is its set, so the
// key is yara:<set>/<rule>. The rule itself has no spans (it is a
// file-level verdict); each matched pattern is a child whose Value and
// span labels are the pattern identifier ("$s1", or "$s1^0x5a" for an
// xor match). Meta holds the rule's meta (repeated identifiers joined
// with ", ") and "tags" (space-separated), which overrides a meta entry
// of that name.
func RuleEvidence(id evidence.BufferID, m *rulesets.Match) (evidence.Evidence, error) {
	k, err := evidence.YaraKey(m.Namespace, m.Rule)
	if err != nil {
		return evidence.Evidence{}, fmt.Errorf("yara-x: %s/%s: %w", m.Namespace, m.Rule, err)
	}
	e := evidence.New(k, m.Namespace, m.Rule)
	if len(m.Meta) > 0 || len(m.Tags) > 0 {
		e.Meta = make(map[string]string, len(m.Meta)+1)
		for _, mv := range m.Meta {
			v := metaString(mv.Value)
			if old, ok := e.Meta[mv.Name]; ok {
				v = old + ", " + v
			}
			e.Meta[mv.Name] = v
		}
		if len(m.Tags) > 0 {
			e.Meta["tags"] = strings.Join(m.Tags, " ")
		}
	}
	for _, p := range m.Patterns {
		c := evidence.Evidence{Kind: evidence.KindYaraRule, Source: m.Namespace, Value: p.ID}
		n := min(len(p.Matches), MaxSpansPerPattern)
		c.Spans = make([]evidence.Span, n)
		for i, h := range p.Matches[:n] {
			label := p.ID
			if h.Xor > 0 {
				label = fmt.Sprintf("%s^0x%02x", p.ID, h.Xor)
			}
			c.Spans[i] = evidence.Span{BufferID: id, Offset: h.Offset, Length: h.Length, Label: label}
		}
		if n < len(p.Matches) {
			c.Meta = map[string]string{"matches": strconv.Itoa(len(p.Matches))}
		}
		e.Children = append(e.Children, c)
	}
	return e, nil
}

func metaString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		if utf8.Valid(x) {
			return string(x)
		}
		return hex.EncodeToString(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}
