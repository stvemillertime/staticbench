package analyze

import (
	"fmt"
	"strings"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/rulesets"
)

// SlotYara is the rule-match slot; a pass that includes it keeps the rule
// set's index bookkeeping (Sync, deleted rules, rule.indexed_hash).
const SlotYara = adapters.SlotYara

// EngineNames are the slots a pass can run, in the order they run.
var EngineNames = []string{adapters.SlotYara, adapters.SlotFeatures}

// Engines builds the specs for the named slots (EngineNames when none):
// the YARA-X rules adapter over set, posting its yara keys, and the
// features adapter over mo (nil: native parsers only), posting feature
// keys. Regions are never posted (M1 decision 3), and strings and capa
// are refused: strings are never indexed, and capa is not enabled in M1.
// fo is the features adapter's options (config.toml's [similarity]), which
// must be the ones the TUI runs with.
func Engines(names []string, rs *engine.RuleSets, mo yarax.ModuleOutput, fo ...adapters.FeatureOptions) ([]Spec, error) {
	if len(names) == 0 {
		names = EngineNames
	}
	want := map[string]bool{}
	for _, n := range names {
		switch n = strings.TrimSpace(n); n {
		case adapters.SlotYara, adapters.SlotFeatures:
			want[n] = true
		case "strings", "floss", "strx":
			return nil, fmt.Errorf("analyze: %s: strings are never indexed: a string gets its counts when it is in the cart", n)
		case adapters.SlotCapa:
			return nil, fmt.Errorf("analyze: this staticbench does not run capa yet")
		default:
			if adapters.StringSlot(n) { // a FLOSS install's slot, floss.<install>
				return nil, fmt.Errorf("analyze: %s: strings are never indexed: a string gets its counts when it is in the cart", n)
			}
			return nil, fmt.Errorf("analyze: unknown engine %q (want %s)", n, strings.Join(EngineNames, ", "))
		}
	}
	var out []Spec
	if want[adapters.SlotYara] {
		out = append(out, Spec{
			Engine: RulesEngine(rs),
			Scope:  index.PostingScope{Kinds: []evidence.Kind{evidence.KindYaraRule}, Sources: []string{rulesets.ProdName}},
		})
	}
	if want[adapters.SlotFeatures] {
		out = append(out, Spec{
			Engine: adapters.NewFeatures(mo, fo...),
			Scope:  FeatureScope(),
		})
	}
	return out, nil
}

// PluginKeyPrefix starts every key of every engine plugin
// (feature:plugin.<name>.<path>=<value>).
const PluginKeyPrefix = "feature:plugin."

// FeatureScope is the postings the features slot owns: every feature key
// but the engine plugins', which only a plugin's own pass posts or drops.
func FeatureScope() index.PostingScope {
	return index.PostingScope{Kinds: []evidence.Kind{evidence.KindFeature}, NotKeyPrefix: PluginKeyPrefix}
}

// PluginSpec is the spec of an engine plugin's adapter (internal/plugin/
// engines): it owns the feature keys under keyPrefix, its own namespace.
// A pass runs one only when it is named (corpus analyze --engine
// plugin.<name>): Engines never includes them.
func PluginSpec(e engine.Engine, keyPrefix string) (Spec, error) {
	if !strings.HasPrefix(keyPrefix, PluginKeyPrefix) || len(keyPrefix) == len(PluginKeyPrefix) {
		return Spec{}, fmt.Errorf("analyze: %q is not an engine plugin's key prefix", keyPrefix)
	}
	return Spec{Engine: e, Scope: index.PostingScope{Kinds: []evidence.Kind{evidence.KindFeature}, KeyPrefix: keyPrefix}}, nil
}

// RulesEngine is the YARA-X rules adapter an indexing pass runs: prod's,
// in the yara-x slot. There is no other rule set and no other slot for
// one.
func RulesEngine(rs *engine.RuleSets) engine.Engine {
	return adapters.NewRules(rs, rulesets.ProdName)
}
