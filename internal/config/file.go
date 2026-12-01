package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sort"

	"github.com/BurntSushi/toml"

	"staticbench/internal/tomlsafe"
)

// File is config.toml. The
// first keys read are the per-view profile defaults. Themes are
// files of their own (themes/), not keys here.
//
//	[views.evidence]
//	profile = "rare-mal"
//	sort = ["good asc", "mal desc"]
type File struct {
	Views map[string]ViewConfig `toml:"views"`
	// Wizard is [wizard]: the rule wizard's defaults.
	Wizard WizardConfig `toml:"wizard"`
	// Carve is [carve]: the carver's password list.
	Carve CarveConfig `toml:"carve"`
	// Similarity is [similarity]: the optional hashes.
	Similarity SimilarityConfig `toml:"similarity"`
	// LLM is [llm]: the agent's CLI. The app reads it and
	// never writes it; Settings' pick is kept in ui.toml.
	LLM LLMConfig `toml:"llm"`
	// RawKeys is [keys] as TOML reads it; Keys is the same, flattened
	// (keys.go).
	RawKeys map[string]any `toml:"keys"`
	Keys    []KeyEntry     `toml:"-"`
}

// LLMConfig is [llm].
//
//	[llm]
//	agent = "claude"         # "claude", "codex" or "antigravity"; unset: the agent is off
//	model = ""               # passed to the CLI; "" is the CLI's own default
//	timeout_s = 300          # one run
//	max_cost_usd = 0.50      # per turn, where the CLI can hold it (claude)
//
//	[llm.claude]
//	path = "claude"          # a name on PATH or a path
//
//	[llm.codex]
//	path = "codex"
//
//	[llm.antigravity]
//	path = "agy"
type LLMConfig struct {
	Agent       string    `toml:"agent"`
	Model       string    `toml:"model"`
	TimeoutS    *int      `toml:"timeout_s"`
	MaxCostUSD  *float64  `toml:"max_cost_usd"`
	Claude      AgentPath `toml:"claude"`
	Codex       AgentPath `toml:"codex"`
	Antigravity AgentPath `toml:"antigravity"`
}

// AgentPath is [llm.claude], [llm.codex] or [llm.antigravity].
type AgentPath struct {
	Path string `toml:"path"`
}

// PathOf is the program for an agent: its path, or its own name
// (Antigravity's program is `agy`).
func (c LLMConfig) PathOf(agent string) string {
	p := ""
	switch agent {
	case "claude":
		p = c.Claude.Path
	case "codex":
		p = c.Codex.Path
	case "antigravity":
		if p = c.Antigravity.Path; p == "" {
			return "agy"
		}
	}
	if p == "" {
		return agent
	}
	return p
}

// check reports what in [llm] cannot be used.
func (c LLMConfig) check() []string {
	var warn []string
	switch c.Agent {
	case "", "claude", "codex", "antigravity":
	default:
		warn = append(warn, fmt.Sprintf("config.toml: [llm] agent %q: use \"claude\", \"codex\" or \"antigravity\" (the agent is off)", c.Agent))
	}
	if c.TimeoutS != nil && *c.TimeoutS <= 0 {
		warn = append(warn, fmt.Sprintf("config.toml: [llm] timeout_s %d: must be above 0 (using 300)", *c.TimeoutS))
	}
	if c.MaxCostUSD != nil && *c.MaxCostUSD < 0 {
		warn = append(warn, fmt.Sprintf("config.toml: [llm] max_cost_usd %g: must be 0 or more (using 0.50)", *c.MaxCostUSD))
	}
	return warn
}

// SimilarityConfig is [similarity].
//
//	[similarity]
//	ssdeep = true   # also compute sb.file.ssdeep for every file (default false)
//
// It changes what the features engine emits, at open and at ingest
// alike, so turning it on makes `corpus analyze` run the features slot
// again for every sample.
type SimilarityConfig struct {
	SSDeep bool `toml:"ssdeep"`
}

// CarveConfig is [carve].
//
//	[carve]
//	passwords = ["infected", "malware"]   # tried on password-protected archives, in order
//
// An unset list is the built-in one (infected, malware, virus,
// password); an empty list tries none.
type CarveConfig struct {
	Passwords []string `toml:"passwords"`
}

// WizardConfig is [wizard].
//
//	[wizard]
//	author = "sm"   # meta author of new rules; default: the login name
type WizardConfig struct {
	Author string `toml:"author"`
}

// ViewConfig is one [views.<name>] table.
type ViewConfig struct {
	// Profile is the view's starting profile ID (default "default").
	Profile string `toml:"profile"`
	// Sort replaces every profile's sort for this view.
	Sort []string `toml:"sort"`
}

// ProfileViews are the views that take a profile: the Evidence panel.
// Structure follows its thresholds. The Strings view took one until
// Its filter is the STRINGS chip's now, and a
// [views.strings] table is reported and ignored.
var ProfileViews = []string{"evidence"}

// maxConfigSize bounds config.toml.
const maxConfigSize = 1 << 20

// ReadFile reads config.toml. A missing file is the zero File. Keys it
// does not know, and [views.*] tables for views that take no profile, are
// warnings, not errors, so an older build still starts.
func ReadFile(path string) (File, []string, error) {
	var f File
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil, nil
	}
	if err != nil {
		return f, nil, fmt.Errorf("config: %w", err)
	}
	if st.Size() > maxConfigSize {
		return f, nil, fmt.Errorf("config: %s is larger than %d bytes", path, maxConfigSize)
	}
	md, err := tomlsafe.DecodeFile(path, &f)
	if err != nil {
		return File{}, nil, fmt.Errorf("config: %w", err)
	}
	var warn []string
	var tops []toml.Key // report a table once, not each key in it
	for _, k := range md.Undecoded() {
		if k[0] == "keys" { // [keys] is read as it is (keys.go)
			continue
		}
		if k[0] == "labeling" { // the label-suggestion thresholds of an older staticbench: nothing reads them
			continue
		}
		if slices.ContainsFunc(tops, func(t toml.Key) bool { return len(t) < len(k) && slices.Equal(t, k[:len(t)]) }) {
			continue
		}
		tops = append(tops, k)
		warn = append(warn, fmt.Sprintf("config.toml: %q is not used yet (ignored)", k.String()))
	}
	f.Keys, f.RawKeys = keyEntries(f.RawKeys), nil
	if w := f.LLM.check(); len(w) > 0 {
		warn = append(warn, w...)
		if !slices.Contains([]string{"", "claude", "codex", "antigravity"}, f.LLM.Agent) {
			f.LLM.Agent = ""
		}
		if f.LLM.TimeoutS != nil && *f.LLM.TimeoutS <= 0 {
			f.LLM.TimeoutS = nil
		}
		if f.LLM.MaxCostUSD != nil && *f.LLM.MaxCostUSD < 0 {
			f.LLM.MaxCostUSD = nil
		}
	}
	names := make([]string, 0, len(f.Views))
	for name := range f.Views {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "strings" {
			warn = append(warn, "config.toml: [views.strings]: the Strings view takes no profile any more; its filter is the STRINGS chip (ignored)")
			delete(f.Views, name)
			continue
		}
		if !slices.Contains(ProfileViews, name) {
			warn = append(warn, fmt.Sprintf("config.toml: [views.%s]: only %v take a profile (ignored)", name, ProfileViews))
			delete(f.Views, name)
		}
	}
	return f, warn, nil
}

// View is the config for view name (zero when unset).
func (f File) View(name string) ViewConfig { return f.Views[name] }
