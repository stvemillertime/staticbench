package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"staticbench/internal/abdiff"
	"staticbench/internal/cart"
	"staticbench/internal/cases"
	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/internal/corpus"
	"staticbench/internal/derive"
	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/engine/yarax"
	"staticbench/internal/index"
	"staticbench/internal/llm/agentcli"
	"staticbench/internal/plugin"
	"staticbench/internal/plugin/engines"
	"staticbench/internal/plugin/viewhost"
	"staticbench/internal/plugin/xform"
	"staticbench/internal/probe"
	"staticbench/internal/queue"
	"staticbench/internal/recent"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
	"staticbench/internal/similarity"
	"staticbench/internal/storage"
	"staticbench/internal/theme"
	"staticbench/internal/tui"
	"staticbench/internal/upkeep"
	"staticbench/internal/usererr"
	"staticbench/internal/wizard"
	"staticbench/internal/wizard/wizhome"
	"staticbench/internal/worker"
)

func newOpenCmd() *cobra.Command {
	var (
		themeName string
		noChaff   bool
		noEngines bool
		noProbes  bool
		flossOpts adapters.FLOSSOptions
	)
	cmd := &cobra.Command{
		Use:   "open [<file>…]",
		Short: "Open samples in the TUI (read-only; they are never executed)",
		Long: `With no file the TUI starts empty: Open… picks a file, Library lists the
published rules and starts a rule from nothing ([+ new rule], ctrl+n) and Settings shows
the corpora, the rule sets and the theme. "staticbench" alone does the same.

Open maps each file read-only, hashes it (sha256 is the buffer ID; files
over 256 MiB get a provisional ID while hashing runs in the background),
and shows hex and strings. Native strings, md5, sha1 and TLSH stream in as
background jobs. With a chaff build (staticbench chaff build), each batch of
strings is scored against goodware in the background too.

The Evidence panel lists every engine's results by kind (YARA-X, CAPA,
FEATURES, STRINGS, REGIONS) with corpus prevalence badges; n / N step
through them, Tab / Shift-Tab through the selected evidence's matches,
and the Inspector shows the details. Right-click (or Shift-F10) opens a
context menu anywhere.

The engines run in the background as well: YARA-X with the prod rule set,
module features (YARA-X modules merged with the native parsers), and
prevalence from index.db, and strings: upstream FLOSS (stack, tight and
decoded strings) for x86/x64 PE, ELF and shellcode, or flogg for every
file; native static strings for everything else or when FLOSS is not
installed. Results are cached per sample under cache/.

Each file opens in its own sample tab (gt / gT or a click on the header
switch), with its own evidence, selection and navigation history. Every
jump (goto, n / N, Tab, Enter) is recorded: Ctrl-O / Alt-Left go back,
Ctrl-I / Alt-Right forward (Ctrl-I needs a terminal with the kitty
keyboard protocol or modifyOtherKeys; elsewhere it is Tab). ":" jumps to
an offset, rva:, va:, sym:, sec: or ev: target.

The Inspector pane says what the selected evidence is and, under that,
lists every corpus sample sharing its key, newest build first, with its
polarity, build time (the PE timestamp), size and TLSH distance (s
sorts). The list follows the selection. p (or a click on a prevalence
badge) pins it on the selected evidence and gives it the keys; g N (or
the list's chip) lets it follow again. Enter opens a sample from the
store in place (Ctrl-O comes back), O or a middle click in a new tab.
Space ticks samples for Common and Diff. Corpus samples are mapped
read-only and never executed.

c puts what is under the cursor in the detection cart (a byte selection,
the hex cursor, evidence, a string, a Structure node or an Inspector
match) and takes a cart item out again (D does too; ctrl+z puts it
back); e edits an item's note. C (or a
click on "Cart N" in the tray) lists the cart, each item with the YARA-X
it contributes: strings, hex patterns, byte-blob hash conditions, module
feature conditions, and copies of existing rules (space opens one).
Each string, hex pattern and blob in the cart is measured over the
corpora in the background (a probe): its badge counts malware files
and goodware files as the scan goes ("3 mal / 0 good ·
41% scanned"), shows the chaff verdict until then, and stops early at 50
goodware files ("common"). Finished probes are kept in index.db, so the
same pattern in a later case is answered at once; --no-probes turns them
off. y
copies the YARA-X of the item, string, bytes or feature under the cursor.

W opens the rule wizard over the cart (S saves a draft, T tests it over
the corpora, w v forks an A/B variant). P saves the draft and publishes
it: its unit test and goals run again over both corpora, and only a pass
writes it into rulesets/prod with its test file, commits it to prod's git
repo and indexes it. L (or ":library") opens the detection library: the
rules by rule set or TTP (] l), each with its test
badge, prevalence and references; Enter opens a rule's reference binary
with the rule selected, R tests every published rule, U twice unpublishes.

The cart and the
navigation history are saved per sample in cases/<sha256>.case under the
staticbench home and restored when the sample opens again.

Each section of the Evidence panel has one filter, the chip on its
heading: ] P / [ P or a click steps it, and % lists its choices. YARA-X,
CAPA and FEATURES step filter profiles (built-ins default, no-goodware,
rare-mal, carted, all, plus profiles/*.toml); a section says how many
entries its profile hides, and H (or a click on "N hidden") shows them
dimmed. STRINGS steps all (every string, the default), uncommon (what is
common in goodware left out) and no goodware; the Strings view has the
same chip, and it is one setting for both. ":filter <expr>" replaces a
section's filter for the session (good == 0 and mal <= 20, kind ==
feature and good% < 0.1, …), g s saves it as a profile in profiles/, and
config.toml's [views.evidence] sets the Evidence panel's starting
profile and sort. @ in the palette lists the sample's evidence keys.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			// What the Settings screen keeps (ui.toml): the theme, the
			// watched corpora. --theme wins over
			// the saved theme for this run.
			var ui config.UI
			var home *config.Paths
			// What cannot be set up is listed in the Status ledger and on
			// the welcome view: stderr is behind the TUI's screen.
			var notes startNotes
			warn := notes.warn
			paths, homeErr := config.Load()
			if homeErr == nil {
				home = &paths
				var err error
				if ui, err = config.ReadUI(paths.UIPath()); err != nil {
					warn("settings", fmt.Sprintf("ui.toml was not read, so the defaults are in use: %v", err))
				}
			}
			// A theme is built in or a file in themes/. One
			// asked for with --theme has to load; a saved one that no
			// longer does (its file was removed or broken) is a warning
			// and the default, so the app still starts.
			themeDir := ""
			if home != nil {
				themeDir = home.Themes
			}
			th, err := theme.Load(themeDir, cmp.Or(themeName, ui.Theme))
			if err != nil {
				if themeName != "" {
					return err
				}
				warn("theme", fmt.Sprintf("%v: mocha is in use", err))
				th = theme.Mocha()
			}
			// STATICBENCH_SPLASH=off skips the opening animation for a
			// harness driving the binary (tools/keylat) whatever ui.toml says.
			opts := tui.Options{Theme: th, Splash: ui.SplashOn() && os.Getenv("STATICBENCH_SPLASH") != "off"}
			opts.Settings = tui.SettingsOptions{UI: ui, Themes: theme.List(themeDir)}
			opts.Settings.ProbeFLOSS = adapters.ProbeFLOSS
			opts.Settings.FLOSSFlag = flossFlag(cmd, flossOpts)
			if home != nil {
				// The installed plugins are listed; none is started here.
				opts.Settings.Plugins = plugin.List(home.Plugins)
				// The agent's CLI: config.toml's [llm], read
				// and never written; Settings looks for each CLI in a job.
				if cfg, _, err := config.ReadFile(home.Config); err == nil {
					opts.Settings.LLM = cfg.LLM
				}
				opts.Settings.ProbeAgent = agentcli.Probe
				// The transform plugins that are switched on are steps in
				// recipes (plugin.<name>). Being a step starts nothing: a
				// program is started, or a module run, when a recipe uses
				// it. They are registered before the saved recipes are
				// read, since one may name such a step.
				xf := xform.New(xform.Options{CacheDir: wasmCache(*home), WASMMemoryMB: ui.WASMMemoryMB})
				defer xf.Close()
				xf.Use(pluginsOn(opts.Settings.Plugins, ui.Plugins))
				opts.Settings.SetTransforms = func(on []*plugin.Manifest) { xf.Use(on) }
				opts.Settings.SetWASMMemory = xf.SetWASMMemory
				opts.Settings.PluginCheck = xf.Check
				// The view plugins that are switched on are tabs of
				// Analysis. One is started when its tab is first shown,
				// and asked for its rows in jobs.
				vh := viewhost.New(viewhost.Options{})
				defer vh.Close()
				opts.Settings.Views = vh
			}
			var wiz *wizhome.Home
			if home != nil {
				paths := *home
				opts.Settings.Home, opts.Settings.UIPath = paths, paths.UIPath()
				opts.Cases = cases.Open(paths.Cases)    // the cart and history per sample
				opts.Recent = recent.Open(paths.Recent) // the Open… picker's recent files
				opts.Derived = derive.Open(paths.Cache) // each sample's derived buffers (a sidecar; no bytes)
				opts.Recipes = tui.LoadRecipes(paths)   // recipes/*.toml: saved transform recipes
				for _, p := range opts.Recipes.Set.Problems {
					warn("recipes", fmt.Sprint(p))
				}
				// The detection cart's "existing rule" items copy the rule's
				// source from its set.
				opts.RuleSource = func(set, name string) (cart.RuleSource, error) {
					r, err := rulesets.FindRule(paths.Rulesets, set, name)
					return cart.RuleSource{Text: r.Text, File: r.File, Line: r.Line}, err
				}
				// Filter profiles (profiles/*.toml and the built-ins) and
				// config.toml's per-view defaults.
				opts.Profiles = tui.LoadProfiles(paths)
				opts.Passwords = opts.Profiles.Config.Carve.Passwords // nil: the built-in list
				// config.toml's [keys]: a line that cannot be used is
				// refused and listed on the Settings screen.
				opts.Keys = opts.Profiles.Config.Keys
				// The rule wizard reads the prelude and schema.toml and
				// saves drafts under rulesets/drafts.
				// With no [wizard] author in config.toml the author is the
				// login name: a rule is not held up for a name.
				author := opts.Profiles.Config.Wizard.Author
				if author == "" {
					author = wizard.LoginName()
				}
				wiz = &wizhome.Home{Rulesets: paths.Rulesets, Author: author}
				opts.Wizard = wiz
				for _, p := range opts.Profiles.Problems {
					warn("profiles", fmt.Sprint(p))
				}
			} else {
				warn("home", fmt.Sprintf("there is no staticbench home, so the cart and the history will not be saved: %v (staticbench doctor says what to fix)", homeErr))
			}
			if !noChaff {
				opts.Chaff = openChaff(warn)
			}
			if noEngines && home != nil {
				st := &storage.Home{Paths: *home} // no index open: sizes and the cache only
				st.SetCacheCap(ui.CacheCap())
				opts.Settings.Storage = st
			}
			if !noEngines {
				eng, probes, rs, rules, fl, plugs, closeEngines := openEngines(cmd, flossOpts, ui, warn)
				defer closeEngines()
				if fl != nil {
					// Settings → FLOSS: the installs that are on, their timeout
					// and -L, for the next file opened or run.
					opts.Settings.SetFLOSS = func(u config.UIFLOSS) {
						fl.Use(flossInstalls(cmd, flossOpts, u))
						go fl.Probe() // what each install covers, off the UI goroutine
					}
				}
				opts.Engines = eng
				// The app's batch runs (the Queue, a sweep, a rule test's
				// corpus stage, a rule profile) parse and scan in scan
				// workers; a tab's own sample stays in this process.
				wp := workerPool(ui, queue.DefaultWorkers())
				if wp != nil {
					defer wp.Close()
					if eng != nil {
						eng.ScanWorkers = wp
					}
				}
				if plugs != nil {
					// The engine plugins that are switched on are slots of
					// the router (plugin.<name>): one that is switched on
					// analyzes the next file opened.
					opts.Settings.SetEngines = func(on []*plugin.Manifest) []error {
						var errs []error
						for _, r := range plugs.Use(on) {
							errs = append(errs, r.Err)
						}
						return errs
					}
				}
				// The upkeep behind the Settings screen: the corpora's
				// counts, watched folders, and a file that is opened and
				// not indexed.
				if db, ok := lookupDB(eng); ok && home != nil && rs != nil {
					opts.Settings.Upkeep = &upkeep.Keeper{DB: db, Paths: *home, RuleSets: rs, Features: featureOptions(*home), Pool: wp}
				}
				if home != nil {
					// Settings → Storage: each store's size, compact,
					// remove a backup, the cache's cap.
					st := &storage.Home{Paths: *home}
					if eng != nil {
						st.DB, _ = lookupDB(eng)
						st.Cache = eng.Cache
					}
					st.SetCacheCap(ui.CacheCap())
					opts.Settings.Storage = st
				}
				if db, ok := lookupDB(eng); ok && wiz != nil {
					// The wizard's corpus test reads the corpora from the
					// store and registers reference binaries.
					if st, err := corpus.OpenStore(home.Store); err == nil {
						tester := ruletest.NewTester(db, st, home.Home)
						if wp != nil {
							tester.Files = wp
						}
						opts.RuleTest = abdiff.NewTester(tester)
						// P promotes a draft to prod through the session's
						// rule sets, so new opens show the rule at once; L
						// reads and tests the detection library.
						pub := homeFor(*home, db, st)
						pub.RuleSets = rs
						if wp != nil {
							pub.Files = wp
						}
						opts.Publish = pub
						// After a publish the open files are scanned
						// again with prod as it is then.
						opts.RefreshRules = tui.RefreshProd(rs, rules.Sets)
					} else {
						warn("corpus store", fmt.Sprintf("it does not open, so the wizard tests a rule on the open sample only: %v", err))
					}
				}
				if probes != nil && !noProbes {
					opts.Probes = probes // the session starts and closes it
				}
			}
			opts.Settings.Startup = notes.list
			// A TUI that did not start, or ended on an error, showed its
			// notices to nobody: they are said on stderr then.
			s, err := tui.OpenSamples(cmd.Context(), args, opts)
			if err != nil {
				notes.print(cmd.ErrOrStderr())
				return err
			}
			if err := s.Run(cmd.Context()); err != nil {
				notes.print(cmd.ErrOrStderr())
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&themeName, "theme", "", "color theme for this run: "+strings.Join(theme.Names(), ", ")+", or a file in themes/ (default: the one chosen in Settings, else mocha)")
	cmd.Flags().BoolVar(&noChaff, "no-chaff", false, "do not load the goodware chaff filter")
	cmd.Flags().BoolVar(&noEngines, "no-engines", false, "do not run YARA-X, features, FLOSS or prevalence (native strings still run)")
	cmd.Flags().BoolVar(&noProbes, "no-probes", false, "do not measure the cart's strings, hex and blobs over the corpora in the background")
	flossFlags(cmd, &flossOpts)
	return cmd
}

// openChaff opens the current chaff build, or returns nil. A missing build
// is normal; any other problem is a warning, since the TUI works without
// it.
func openChaff(warn func(what, why string)) *chaff.Filter {
	paths, err := config.Load()
	if err == nil {
		var f *chaff.Filter
		if f, err = chaff.OpenCurrent(paths.Chaff); err == nil {
			return f
		}
	}
	if !errors.Is(err, chaff.ErrNoBuild) {
		warn("chaff", fmt.Sprintf("the chaff filter was not loaded, so no string has a goodware verdict: %v", err))
	}
	return nil
}

// openEngines builds the M1 engine pool: the prod rule set (loaded in the
// first job, not here), YARA-X module output (the capi fork when built in,
// else yr dump; without either, native features only), the per-sample
// result cache and index.db for prevalence, and the strings slot (FLOSS,
// found on first use, then strx). Problems are warnings: the TUI
// works without engines. The returned func closes what was opened, after
// the session has stopped its jobs.
func openEngines(cmd *cobra.Command, flossOpts adapters.FLOSSOptions, ui config.UI, warn func(what, why string)) (*tui.Engines, *probe.Manager, *engine.RuleSets, *adapters.Rules, *adapters.FLOSSSet, *engines.Set, func()) {
	p, err := buildEngines(cmd, flossOpts, ui, warn)
	if err != nil {
		warn("engines", fmt.Sprintf("not started, so there is no YARA-X, no features and no corpus counts (native strings still run): %s", usererr.Text(err)))
		return nil, nil, nil, nil, nil, nil, func() {}
	}
	eng := p.eng
	var probes *probe.Manager
	if store, err := corpus.OpenStore(p.paths.Store); err == nil {
		eng.SamplePath = store.Path // pivot samples open read-only from the store
		// Background prevalence probes read the same store and index.db.
		probes = probe.New(probe.Config{DB: p.db, Store: store})
	} else {
		warn("corpus store", fmt.Sprintf("it does not open, so pivot samples cannot be opened and the cart gets no probes: %v", err))
	}
	return eng, probes, p.rs, p.rules, p.floss, p.plugins, p.close
}

// enginePool is what buildEngines opened: the TUI's pool (open) and the
// headless commands' (triage, evidence) are the same one.
type enginePool struct {
	paths config.Paths
	db    *index.DB
	eng   *tui.Engines
	rs    *engine.RuleSets
	rules *adapters.Rules
	// floss is the FLOSS installs that are on, each a slot of the router:
	// Settings switches them.
	floss *adapters.FLOSSSet
	// plugins is the engine plugins that are switched on, each a slot of
	// the router.
	plugins *engines.Set
	// modules names how YARA-X's module outputs are read ("capi",
	// "dump"), "" when they are not (native parsers only): the ledger's.
	modules string
	close   func()
}

// buildEngines opens the home, index.db, the rule set (prod) and the
// router, with the
// engine plugins that are switched on (ui.toml's plugins) in slots of
// their own after the built-in ones. A plugin is not started here: its
// program starts when a buffer is first routed to it. A missing YARA-X
// module output is a warning (native features only); anything else is
// the error.
func buildEngines(cmd *cobra.Command, flossOpts adapters.FLOSSOptions, ui config.UI, warn func(what, why string)) (*enginePool, error) {
	paths, db, err := openHome(cmd.Context())
	if err != nil {
		if db != nil {
			_ = db.Close()
		}
		return nil, err
	}
	mo, err := yarax.New()
	if err != nil {
		warn("yara-x modules", fmt.Sprintf("YARA-X's module features are unavailable, so features come from the native parsers only: %s", usererr.Text(err)))
		mo = nil
	}
	if !ui.Limits.InProcess {
		noSandbox(worker.Sandbox, warn)
	}
	rs := engine.NewRuleSets(paths.Rulesets, paths.Compiled, 0, rulesTimeout)
	rules := adapters.NewRules(rs, scanSets()...)
	closeAll := func() {
		rs.Close()
		if c, ok := mo.(interface{ Close() error }); ok {
			_ = c.Close()
		}
		_ = db.Close()
	}
	router, err := adapters.DefaultRouter(featureOptions(paths), rules, mo, nil)
	if err != nil {
		closeAll()
		return nil, err
	}
	// Every FLOSS install that is on, each in a slot of its own after
	// strx's. What an install covers (flogg: every file) is known once it
	// is probed; until then it is routed every file and decides.
	fl := adapters.NewFLOSSSet(flossInstalls(cmd, flossOpts, ui.FLOSS)...)
	if err := fl.Bind(router); err != nil {
		closeAll()
		return nil, err
	}
	go fl.Probe()
	plugs := engines.New(engines.Options{})
	for _, r := range plugs.Use(pluginsOn(plugin.List(paths.Plugins), ui.Plugins)) {
		warn("plugins", r.Err.Error())
	}
	if err := plugs.Bind(router); err != nil {
		plugs.Close()
		closeAll()
		return nil, err
	}
	closeBuiltin := closeAll
	closeAll = func() {
		plugs.Close() // its runs are over: the session stopped its jobs
		closeBuiltin()
	}
	cache := engine.NewResultCache(paths.Cache)
	cache.SetCap(ui.CacheCap()) // Settings → Storage changes it while the app runs
	modules := ""
	if mo != nil {
		modules = mo.Name()
	}
	eng := &tui.Engines{Router: router, Cache: cache, Lookup: db, Modules: modules}
	return &enginePool{paths: paths, db: db, eng: eng, rs: rs, rules: rules, floss: fl, plugins: plugs, modules: modules, close: closeAll}, nil
}

// rulesTimeout bounds one YARA-X scan in the TUI (YARA-X rounds it up to
// whole seconds).
const rulesTimeout = 60 * time.Second

// lookupDB is the engines' index.db, when they opened one.
func lookupDB(eng *tui.Engines) (*index.DB, bool) {
	if eng == nil {
		return nil, false
	}
	db, ok := eng.Lookup.(*index.DB)
	return db, ok
}

// featureOptions is config.toml's [similarity] for the features adapter.
// The TUI, lookup and corpus analyze all read it here, so a sample's
// cached features and its postings come from one setting. A config file
// that does not read is the defaults: the TUI reports the problem.
func featureOptions(paths config.Paths) adapters.FeatureOptions {
	cfg, _, err := config.ReadFile(paths.Config)
	if err != nil {
		return adapters.FeatureOptions{}
	}
	return adapters.FeatureOptions{Similarity: similarity.Options{SSDeep: cfg.Similarity.SSDeep}}
}

// scanSets is the rule sets scanned on open: prod alone.
// A draft matches in its own test, and everywhere
// once it is published.
func scanSets() []string { return []string{rulesets.ProdName} }
