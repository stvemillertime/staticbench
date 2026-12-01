package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/BurntSushi/toml"

	"staticbench/internal/fsutil"
	"staticbench/internal/tomlsafe"
)

// UI is ui.toml: what the Settings screen changes. It is
// a file of its own because the app writes it; config.toml is the
// analyst's, with their comments, and the app never rewrites it.
//
//	theme = "mocha"
//	watch = ["inbox"]           # corpora ingested and indexed while the app runs
//	[layout_sizes]              # the borders that were dragged
//	triage = [31.0, 26.0]
//	"triage@rules" = [42.0, 26.0] # and with the Rules page's Cart pane on
//	plugins = ["xor-bruteforce"] # the plugins that are switched on
//	agent = "claude"            # the agent CLI, over config.toml's [llm] agent
//	llm_confirm = "first"       # first, always or never: when an ask waits for Send
//	llm_model = "opus"          # over [llm] model, timeout_s and max_cost_usd
//	llm_timeout_s = 300
//	llm_max_cost_usd = 0.5
//	library_drawer = 18         # the Library drawer's rows, when it was resized
//	splash = false              # no bench-press animation when the app starts
//	cache_cap_mb = 4096         # the result cache's cap (LRU), 2048 when unset
//	[limits]                    # what one hostile sample may cost
//	sample_timeout = 60         # seconds an open's work may take, 60 when unset
//	memory_mb = 8192            # the process's soft memory limit, none when unset
//	[floss]                     # FLOSS: every install that is on runs on a file it reads
//	path_off = false            # floss on PATH switched off
//	timeout = "5m"              # one run's time limit
//	large_file = false          # -L: deobfuscate files over FLOSS's limit
//	[[floss.install]]
//	name = "floss-go"
//	path = "/abs/path/floss-go"
//	off = false                 # switched off: it is kept and does not run
//	args = []                   # its flags, when not FLOSS 3's or 4's
type UI struct {
	// Theme is a built-in theme's name; "" is the default.
	Theme string `toml:"theme"`
	// OldScan, OldNewRules and OldRuleFolders are what an older
	// staticbench kept about rule sets other than prod: the ones scanned
	// on open, the ones the wizard saved into and the folders kept
	// outside rulesets/. There is one rule set now.
	// They are read so the app can say what to import (GoneRuleSets). The
	// app writes ui.toml without them once it has said so
	// (WithoutOldRuleSets); a command that changes one setting before
	// then writes them back as they were.
	OldScan        []string       `toml:"scan,omitempty"`
	OldNewRules    []string       `toml:"new_rules,omitempty"`
	OldRuleFolders []UIRuleFolder `toml:"rule_folder,omitempty"`
	// Watch lists the corpora whose folders are walked for new files
	// while the app runs.
	Watch []string `toml:"watch"`
	// LayoutSizes are the layout's split sizes where its borders were
	// dragged, outer splits first: a fixed side's cells or the first
	// side's share (layout.Sizes). The keys are LayoutSizeKeys; there
	// is one layout. The layout and layout_types keys of an older
	// ui.toml, and the sizes of the layouts there were then, are not
	// read and are gone at the next write.
	LayoutSizes map[string][]float64 `toml:"layout_sizes,omitempty"`
	// Plugins are the installed plugins that are switched on, by name.
	// One that is not listed is never started.
	Plugins []string `toml:"plugins,omitempty"`
	// PluginBuilds is the sha256 of each switched-on plugin's entry when
	// it was switched on: a plugin whose entry no longer
	// matches is marked "rebuilt since it was switched on" in Settings.
	// It still runs (the development loop); the mark says which build was
	// approved. A name not in Plugins is dropped when ui.toml is written.
	PluginBuilds map[string]string `toml:"plugin_builds,omitempty"`
	// WASMMemoryMB is the most memory a wasm transform is given, whatever
	// its manifest asks: 512, 1024, 2048 or 4096; 0 is 512.
	WASMMemoryMB int `toml:"wasm_memory_mb,omitempty"`
	// CacheCapMB is the size the per-sample result cache (cache/<ab>/
	// *.sbp) is kept under, in MiB, by evicting the least recently used
	// packs; 0 is the default, 2048.
	CacheCapMB int `toml:"cache_cap_mb,omitempty"`
	// Agent is Settings' pick of the agent CLI over config.toml's [llm]
	// agent: "claude", "codex", "antigravity", "off", or "" for config.toml's.
	Agent string `toml:"agent,omitempty"`
	// LLMConfirm is when an ask shows what goes out and waits for Send:
	// "first" (the first send of a session, the default),
	// "always" or "never".
	LLMConfirm string `toml:"llm_confirm,omitempty"`
	// LLMModel, LLMTimeoutS and LLMMaxCostUSD are Settings' values over
	// config.toml's [llm] model, timeout_s and max_cost_usd;
	// unset is config.toml's. LLMModel "" is the CLI's
	// own default.
	LLMModel      *string  `toml:"llm_model,omitempty"`
	LLMTimeoutS   *int     `toml:"llm_timeout_s,omitempty"`
	LLMMaxCostUSD *float64 `toml:"llm_max_cost_usd,omitempty"`
	// Splash is whether the bench-press animation plays when the app
	// starts; unset is on.
	Splash *bool `toml:"splash,omitempty"`
	// LibraryDrawer is the height of the Library's drawer in rows, when
	// the analyst made it taller or shorter; 0 is
	// the default share of the page.
	LibraryDrawer int `toml:"library_drawer,omitempty"`
	// Mutations is the string-mutation picker's last choice.
	Mutations UIMutations `toml:"mutations,omitempty"`
	// Limits bound what one sample may cost.
	Limits UILimits `toml:"limits,omitempty"`
	// StringsWrap is the Strings view's [wrap lines] switch:
	// a long string goes on over the next rows. Unset is off.
	StringsWrap bool `toml:"strings_wrap,omitempty"`
	// FLOSS is the FLOSS installs and the one in use.
	FLOSS UIFLOSS `toml:"floss,omitempty"`
}

// UIFLOSS is ui.toml's [floss] (ADR 0006): the FLOSS
// installs the analyst named in Settings, which of them are on, and how
// they run. Every install that is on runs on every file it reads, each
// in a slot of its own. staticbench's --floss
// and --floss-timeout flags win over it for a run.
type UIFLOSS struct {
	// Use and OnOpen are what an older staticbench kept: the one install
	// in use, and whether FLOSS ran on open. They are read, so an older
	// ui.toml loads, and ignored: every install that is on runs, on every
	// open.
	Use    string `toml:"use,omitempty"`
	OnOpen *bool  `toml:"on_open,omitempty"`
	// PathOff switches off "floss" on PATH, the install that needs no
	// naming; unset, it runs when it is there.
	PathOff bool `toml:"path_off,omitempty"`
	// Timeout is one run's time limit, as a Go duration ("5m"); "" is the
	// adapter's default.
	Timeout string `toml:"timeout,omitempty"`
	// LargeFile passes -L: FLOSS deobfuscates a file over its limit
	// (16 MiB in FLOSS 3, 64 MiB in 4) instead of giving static strings.
	LargeFile bool `toml:"large_file,omitempty"`
	// Installs are the FLOSS executables named in Settings.
	Installs []UIFLOSSInstall `toml:"install,omitempty"`
}

// UIFLOSSInstall is one [[floss.install]].
type UIFLOSSInstall struct {
	Name string `toml:"name"`
	Path string `toml:"path"`
	// Off: the install is kept and does not run.
	Off bool `toml:"off,omitempty"`
	// Args is its command line when it is neither FLOSS 3's nor 4's (a
	// fork): {format} and {minlen} are filled in, and the sample's path
	// always goes last, after "--". Empty: the flags of its dialect.
	Args []string `toml:"args,omitempty"`
}

// TimeoutDur is timeout as a duration, 0 when unset or unreadable.
func (f UIFLOSS) TimeoutDur() time.Duration {
	d, err := time.ParseDuration(f.Timeout)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

// Install is the install named name.
func (f UIFLOSS) Install(name string) (UIFLOSSInstall, bool) {
	for _, in := range f.Installs {
		if in.Name == name {
			return in, true
		}
	}
	return UIFLOSSInstall{}, false
}

// UILimits is ui.toml's [limits]: the net under a sample
// built to hang staticbench or use up its memory.
type UILimits struct {
	// SampleTimeout is how many seconds the work of one sample's open
	// may take (triage, a Queue file, a tab's jobs and commands); 0 is
	// deadline.DefaultSample, 60.
	SampleTimeout int `toml:"sample_timeout,omitempty"`
	// MemoryMB is the Go runtime's soft memory limit
	// (debug.SetMemoryLimit), in MiB: near it the collector works
	// harder, so the heap a hostile file grows is given back sooner. 0
	// is none (the runtime's default).
	MemoryMB int `toml:"memory_mb,omitempty"`
	// InProcess runs the batch commands' parsing and scanning (analyze,
	// ingest, rule test and profile, the Queue) in this process instead
	// of in sandboxed scan workers (ADR 0005): a sample
	// that faults inside YARA-X then ends the whole run. For a look at
	// a problem with the worker itself; off by default.
	InProcess bool `toml:"in_process,omitempty"`
	// WorkerMemoryMB is one scan worker's memory limit, in MiB, polled:
	// a worker over it is killed and its sample recorded crashed. 0 is
	// 4096.
	WorkerMemoryMB int `toml:"worker_memory_mb,omitempty"`
}

// SampleTimeout is [limits] sample_timeout as a duration, 0 for the
// default.
func (u UI) SampleTimeout() time.Duration {
	return time.Duration(max(u.Limits.SampleTimeout, 0)) * time.Second
}

// MemoryLimit is [limits] memory_mb in bytes, 0 for none.
func (u UI) MemoryLimit() int64 { return int64(max(u.Limits.MemoryMB, 0)) << 20 }

// SplashOn is whether the opening animation plays: on unless ui.toml
// says splash = false.
func (u UI) SplashOn() bool { return u.Splash == nil || *u.Splash }

// CacheCap is the result cache's cap in bytes, 0 for the default
// (engine.DefaultCacheCap).
func (u UI) CacheCap() int64 { return int64(max(u.CacheCapMB, 0)) << 20 }

// UIRuleFolder is one [[rule_folder]] of an older ui.toml.
type UIRuleFolder struct {
	Name string `toml:"name"`
	Path string `toml:"path"`
}

// GoneRuleSet is a rule set an older ui.toml named that is not one any
// more: its name, and its folder when ui.toml said where it is (a set
// with no Path was a folder of that name under rulesets/).
type GoneRuleSet struct {
	Name, Path string
}

// GoneRuleSets are the rule sets u's old keys name other than prod and
// drafts, each once, the folders kept elsewhere first. drafts reports
// whether drafts was scanned on open, which it no longer is.
func (u UI) GoneRuleSets() (gone []GoneRuleSet, drafts bool) {
	seen := map[string]bool{"": true, "prod": true, "drafts": true}
	for _, f := range u.OldRuleFolders {
		if !seen[f.Name] {
			seen[f.Name] = true
			gone = append(gone, GoneRuleSet(f))
		}
	}
	for _, l := range [][]string{u.OldScan, u.OldNewRules} {
		for _, n := range l {
			if !seen[n] {
				seen[n] = true
				gone = append(gone, GoneRuleSet{Name: n})
			}
		}
	}
	return gone, slices.Contains(u.OldScan, "drafts")
}

// UIMutations is ui.toml's [mutations].
type UIMutations struct {
	// Picked are the mutation IDs last picked; none is the default set.
	Picked []string `toml:"picked,omitempty"`
}

// UIPath is ui.toml in home.
func (p Paths) UIPath() string { return filepath.Join(p.Home, "ui.toml") }

// ReadUI reads ui.toml. A missing file is the zero UI.
func ReadUI(path string) (UI, error) {
	var u UI
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		return u, fmt.Errorf("config: %w", err)
	}
	if len(b) > maxConfigSize {
		return u, fmt.Errorf("config: %s is larger than %d bytes", path, maxConfigSize)
	}
	if _, err := tomlsafe.Decode(b, &u); err != nil {
		return UI{}, fmt.Errorf("config: %s: %w", path, err)
	}
	for k := range u.LayoutSizes {
		if !slices.Contains(LayoutSizeKeys, k) {
			delete(u.LayoutSizes, k)
		}
	}
	if len(u.LayoutSizes) == 0 {
		u.LayoutSizes = nil
	}
	return u, nil
}

// LayoutSizeKeys are layout_sizes' keys: the layout's borders, and its
// borders while the Rules page's Cart pane is on.
var LayoutSizeKeys = []string{"triage", "triage@rules"}

// WriteUI writes ui.toml in place (fsutil.WriteAtomic), so a crash or a
// power loss leaves the old one. The TUI calls it only from its one
// writer goroutine (internal/tui/uiwriter.go, ADR 0004).
func WriteUI(path string, u UI) error {
	var b bytes.Buffer
	b.WriteString("# Written by staticbench's Settings screen. Edit config.toml for everything else.\n")
	if len(u.PluginBuilds) > 0 { // only the builds of plugins that are on
		builds := map[string]string{}
		for _, n := range u.Plugins {
			if h, ok := u.PluginBuilds[n]; ok {
				builds[n] = h
			}
		}
		u.PluginBuilds = builds
		if len(builds) == 0 {
			u.PluginBuilds = nil
		}
	}
	if err := toml.NewEncoder(&b).Encode(u); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := fsutil.WriteAtomic(path, b.Bytes(), 0o600); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// WithoutOldRuleSets is u with nothing of an older ui.toml's other rule
// sets (scan, new_rules, [[rule_folder]]): what the app writes once it
// has told the analyst about them.
func (u UI) WithoutOldRuleSets() UI {
	u.OldScan, u.OldNewRules, u.OldRuleFolders = nil, nil, nil
	return u
}

// Clone is a deep copy of u: a version handed to another goroutine (the
// TUI's ui.toml writer) is not changed under it.
func (u UI) Clone() UI {
	u.OldScan = slices.Clone(u.OldScan)
	u.Watch = slices.Clone(u.Watch)
	u.Plugins = slices.Clone(u.Plugins)
	u.PluginBuilds = maps.Clone(u.PluginBuilds)
	u.OldNewRules = slices.Clone(u.OldNewRules)
	u.OldRuleFolders = slices.Clone(u.OldRuleFolders)
	u.Mutations.Picked = slices.Clone(u.Mutations.Picked)
	if u.LayoutSizes != nil {
		m := make(map[string][]float64, len(u.LayoutSizes))
		for k, v := range u.LayoutSizes {
			m[k] = slices.Clone(v)
		}
		u.LayoutSizes = m
	}
	if u.LLMModel != nil {
		v := *u.LLMModel
		u.LLMModel = &v
	}
	if u.LLMTimeoutS != nil {
		v := *u.LLMTimeoutS
		u.LLMTimeoutS = &v
	}
	if u.LLMMaxCostUSD != nil {
		v := *u.LLMMaxCostUSD
		u.LLMMaxCostUSD = &v
	}
	u.FLOSS = u.FLOSS.Clone()
	return u
}

// Clone is a deep copy of f.
func (f UIFLOSS) Clone() UIFLOSS {
	if f.OnOpen != nil {
		v := *f.OnOpen
		f.OnOpen = &v
	}
	f.Installs = slices.Clone(f.Installs)
	for i := range f.Installs {
		f.Installs[i].Args = slices.Clone(f.Installs[i].Args)
	}
	return f
}
