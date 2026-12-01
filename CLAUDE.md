# CLAUDE.md — staticbench

staticbench is a Go TUI for fast static malware triage and YARA-X rule writing.
`docs/PLAN.md` is the status, the known gaps and the roadmap, and nothing else.
Keep it short. When a branch merges, update its status line and roadmap row in
a sentence or two. A branch's details go in its commit message, never in
PLAN.md: no build notes, gate logs or decision essays. The design is the code,
`docs/adr/`, `docs/PLUGINS.md` and the tests.

## Safety: this repo handles live malware

- Never execute, emulate, or `go run` against a sample. Samples are opened
  read-only (mmap) and only parsed.
- Never commit real malware or goodware binaries. Test fixtures are generated
  by code in `testdata/gen/` (synthetic PE/ELF/Mach-O built by Go) or are tiny
  hand-made byte blobs.
- Tests and tools never read from `~/.staticbench/corpora/` unless a command
  explicitly targets it. CI runs without any corpus.
- Do not send sample bytes to any network service from tests or tooling.

## Hard constraints

- YARA-X only, through its Go bindings (cgo). No classic YARA, no libyara.
- Rules never contain `import` lines. Every rule set compiles against
  `rulesets/prod/_global/prelude.yar`. The exporter inlines the imports and
  helpers a rule uses.
- Rules use approved modules only: `rulesrc.ApprovedModules` is the
  allow-list, and `console` is never on it. A rule, prelude or rule set that
  imports or names any other module is rejected before it is compiled
  (`rulesrc.CheckModules`), by the compiler (`BanModule`) and as compiled
  rules (`checkImports`), even where YARA-X would accept it.
- capa and FLOSS are the regular upstream tools, run as subprocesses behind the
  `CapabilityEngine` and `StringsProvider` adapters. Never call them directly
  from views or core code. Results are cached by sha256.
- Code analysis is per file and on demand (M3a):
  linear disassembly, recursive descent of one function at a time, and
  linear xref scans. Decoders are pure Go (`golang.org/x/arch`), never a cgo
  disassembler. The code model (functions, blocks, xrefs) lives in memory or
  a per-sample sidecar under `cache/`, never in `index.db`. Code prevalence
  and reuse come only from on-demand YARA-X scans. No whole-program
  auto-analysis, decompilation, emulation or function-hash/FLIRT databases,
  and no hand-off to Binary Ninja, Ghidra or any external disassembler.
- A plugin is somebody's program. It is started only through
  `internal/plugin` (a supervised child, JSON-RPC over stdio by
  `internal/rpc`), and only if the analyst switched it on in Settings
  (`ui.toml`'s `plugins`). It reads sample bytes through the host methods
  and is never given a path. Whatever it does wrong ends in a message,
  never a hang. `docs/PLUGINS.md` is the contract: change it with the code.
- A transform plugin is a recipe step, `plugin.<name>`, and nothing else:
  `internal/plugin/xform` puts the ones that are on into the transform
  table and runs them (a program by `transform.apply`, a `wasm` module in
  wazero with no file system, network, environment or clock). Recipes,
  saved recipes and lineage have no code of their own for plugins.
- An engine plugin is one more `engine.Engine`, `plugin.<name>`, and
  nothing else: `internal/plugin/engines` puts the ones that are on into
  the router and asks each `engine.analyze` for one buffer at a time. What
  it emits is kept only after `plugin.Checked`: feature keys in its own
  namespace (`feature:plugin.<name>.<path>=<value>`) and spans inside the
  buffer. Its evidence is indexed only by `corpus analyze --engine
  plugin.<name>`. Views, the store and the pipeline have no code of their
  own for plugins.
- A view plugin is one more tab of Analysis, drawn by
  `internal/tui/views/pluginview` from the last grid it was given, and
  nothing else: the view never calls a plugin. `internal/plugin/viewhost`
  asks `view.render` and `view.event` in jobs; a grid is drawn only after
  `plugin.CheckGrid` (role names, never colours; regions in the grid;
  actions in the buffer). The cursor, the scrolling and the keys are the
  host's: no key is sent to a plugin. Its words are explained by its
  manifest's `[[glossary]]`.
- No team or server features. They are decided against in PLAN.md.

## Architecture invariants

- One `Evidence` type for every engine. Views branch on `Kind` only for
  presentation, never on the engine. capa gets exactly the same affordances as
  YARA-X.
- Evidence keys are stable and engine-independent (`yara:<set>/<rule>`,
  `capa:<name>`, `feature:<path>=<value>`, `string:<sha1>`). Changing the key
  grammar is a migration, not a refactor.
- The `strings` slot is always strx. Every FLOSS install that is on is a
  slot of its own (`floss.<install>`, `adapters.FLOSSSet`) and a source of
  its own, cached on its own; it sends what FLOSS found and nothing of
  strx's. A store is given strx's batches first (the TUI starts the
  installs when strx has ended), and what reads all the sources' strings
  together (the stack strings' fold, the XOR scan's, the counts by source)
  waits for `triage.StringsEnded`. No setting picks one install or skips
  FLOSS on open (ADR 0006's amendment).
- The corpus index holds only YARA-X matches, YARA-X module features, capa
  matches, and the features of an engine plugin the analyst ran a pass
  for. Strings are never bulk-indexed. Strings in the cart get prevalence from
  background probes; goodware noise is filtered by the chaff filter
  (under 1 GB).
- `internal/triage` is the open of a sample without the screen, and
  `staticbench triage` and `evidence` print from it. Evidence that no engine
  slot sends (data tables, constants, stack strings) is made there, by the
  functions the TUI's jobs call, so the CLI prints what the TUI holds
  (`TestTriageParity`). New evidence goes in through it, not through a view.
  The agent's llm-injection-text strings are made there too
  (`triage.InjectionEvidence`), but only by a turn: an open has none.
- Every processor and subsystem of an open has a record in the ledger
  (`internal/runlog`), whatever happened to it: `triage.Steps` makes them
  from `triage.Facts`, and an adapter adds what only it knows through
  `engine.Batch.Steps` (cached with its result). A new processor adds its
  step there. Finding nothing is a count of zero on a step that ran, never
  a missing row.
- Engines stream results over the event bus. Nothing on the UI goroutine does
  I/O or scanning; ui.toml is written by its one writer goroutine.
- The batch paths (analyze, ingest, rule test and profile, the Queue) sniff
  and run YARA-X in the scan worker (`internal/worker`, ADR 0005): a
  sandboxed `staticbench worker` child, started through `internal/plugin`'s
  supervisor and given descriptors, never paths. A crash, hang or runaway
  there costs one sample. A tab's own sample stays in this process.
- A file is written in place only through `internal/fsutil` (ADR 0004), and
  a rule-set folder through an `os.Root` on it.
- Views take their value types from leaf packages (ADR 0003) and reach no
  SQLite, YARA-X, store or engine package through any import. A feature's
  messages go to its controller, which gets the App's shell (ADR 0002).
- There is one rule set, `prod`: the published rules, which decorate every
  file that is opened and are the only rules the corpus index holds
  (`yara:prod/<rule>`, the `yara-x` slot). Rule status is `draft` or
  `published`. `drafts` is where a rule in progress is saved, one rule per
  file; it is never scanned on open or indexed, and a draft matches only in
  its own test. Rules written elsewhere come in by import (`rule import`,
  the Rules page's `[+ import…]`), never as a second set: no setting, flag
  or folder adds one. A published rule can be switched off
  (`<file>.yar.off` in `prod`): it stays saved and matches nothing.

## TUI conventions

- Bubble Tea v2 + Lip Gloss with the custom tiling layout engine.
- There is one layout, triage (`layout.Triage`): Evidence, the center and
  the Inspector side by side. A border can be dragged and `ctrl+w 0` puts
  the borders back. No other layout, layout file or layout picker: do not
  add one.
- Every action is reachable by keyboard, by mouse (click or right-click menu),
  and from the command palette. Add all three, or none.
- The center panel shows one page: Analysis (the sample's views, with the
  tab strip), Status, Agent, Rules, Queue or Settings. The toolbar's page
  buttons pick it and the one showing is lit (Status is first; Settings'
  button is `⚙`). A page is never opened or
  closed. Analysis, Status and Agent are the sample's (each sample tab has
  its own); Rules, Queue and Settings are the app's: one view for every
  tab, kept when the tab is switched. Status (`internal/tui/status.go`,
  `views/status`) draws the tab's ledger and nothing else: the tab fills
  `triage.Facts` and `triage.Steps` makes the rows' steps, so a new
  processor shows there by adding its step, never by code in the page.
  Beside it the Evidence panel is hidden and the Inspector panel is the
  Detail pane (`internal/tui/statuspane.go`, `Panel.over`): what the
  ledger holds about the row under the page's cursor, never folded, with
  borders of its own (`triage@status` in ui.toml). Settings hides both
  side panels. A hidden panel has no strip and takes no focus
  (`layout.SetFolded`'s hidden). The Status
  toolbar button carries the worst state's mark, and every count that
  lists somewhere is a link to exactly those rows (a string count sets
  the Strings view's kinds and source chips). The ledger is made in a
  frame: it never reads the strings there (`wantLedger` counts them). Rules is every YARA-X rule on one page
  (`internal/tui/rulespage.go`, `views/rules`): the list (the rules IN
  PROGRESS, then the library's) and a drawer with the rule under the
  list's cursor, which for a rule in progress is the rule wizard. The
  cart of the sample on screen is the Evidence panel while Rules shows
  (`internal/tui/cartpane.go`, `Panel.over`): the Cart pane, never
  folded, with borders of its own (`triage@rules` in ui.toml). The
  page's parts are the Library and Wizard views (and that Cart); one has
  the keys, and `Panel.view` is that part (`Panel.page` is the page). A
  rule in progress is a sample tab's cart draft, or a
  rule with no sample. A rule never opens a tab. The breadcrumb row is drawn on Analysis only.
  Analysis's eight views are always in its strip and never close: Hex,
  Strings, Structures, Functions, Dis, Xrefs, then the COMPARE group
  (`internal/tui/compare.go`): Common, Diff, after a heavier separator,
  with the compare bar as their first row. The number row follows the
  order (`1`–`8`; `9` is a view plugin's tab). An empty one says how to
  fill it. A strip with no room shows `›N` for the tabs it cut.
- The Inspector panel shows the Inspector pane (`views/sidepane`), two
  parts with one of them holding the keys, as on the Rules page
  (`views.Composite`): what the selected evidence is (`views/inspect`),
  and under it the pivot list (`views/pivot`), every corpus sample that
  has it. The list follows the selection. `p` pins it on a key and gives
  it the keys (a composed, time or code pivot is always pinned); `g N` or
  its chip lets it follow again. Samples ticked there are what Common and
  Diff read. The list never takes the center. There is no Near
  view and no TLSH neighbour index.
- Every color comes from the theme. No hard-coded colors in views.
- A sample's text (names, values, strings, paths) is drawn through
  `theme.Tokens.Esc` (or `views.Esc`), and the row around it through
  `RenderEsc`: its hidden characters show as escapes in the `Hidden`
  role. `Clean` is the guard, not the display
  (`TestRVSEC006ViewsEscapeThemselves`).
- Views render only visible rows. The keystroke-to-redraw budget is 16 ms.
- Every word, letter or mark a view draws that is not the sample's own data
  (a column heading, a chip, a button, a glyph) gets an entry in
  `internal/tui/glossary.go`, so hovering it and Explain (`F1`) say what it
  means.
- Rule text is typed where it is drawn, with `internal/tui/views/ruletext`
  (the Rules page's drawer). No editor opens over the screen for it.
- Backgrounds come from `theme.Tokens.Paint` on a whole layer (bars, side
  panels, overlays). A view never paints a panel background itself.
- The app writes `ui.toml` (Settings; the layout's dragged sizes too). It
  never rewrites `config.toml`.

## Performance budgets are tests

The performance budgets are the benchmarks in `bench/`: a test's budget
constant is the budget. A change that slows a budgeted path must update its benchmark and
explain why in the PR.

## Commands

```bash
make bootstrap                # build the YARA-X C library from source (once)
make install                  # the binary, into ~/.local/bin (PREFIX=...)
staticbench doctor            # check the install: build, YARA-X, git, home, FLOSS, sandbox, terminal
make build                    # every package, then the binary (./staticbench)
go test ./...                 # unit tests, no corpus needed
go test -run TestGolden ./... # golden-output tests for views and reports
go test -bench . ./bench/     # performance budgets
go test -fuzz FuzzParsePE ./internal/parsers/pe   # fuzz parsers before release
golangci-lint run
make check-fork               # yarax against the patched YARA-X C API (-tags yrx_fork)
make check-public             # the leak scan: no names, hosts, sample paths or hashes in tracked files
```

The YARA-X C library is built by `scripts/bootstrap-yarax.sh` (`make
bootstrap`; it needs Rust via rustup, `cargo install cargo-c --locked` and
pkg-config): YARA-X 1.25.0 with
`third_party/yara-x/0001-capi-module-outputs.patch` into
`$YARAX_FORK_PREFIX` (default `~/.local/yara-x-fork`), and with `--stock`
(`make bootstrap-dev`) the unpatched one into `$YARAX_PREFIX` (default
`~/.local/yara-x`), which `make check` tests against when it is there, and
with `--yr` (`bootstrap-dev` too) `yr` into `$YARAX_FORK_PREFIX/bin`.
`.github/workflows/check.yml` is CI: `make check` on macOS arm64, and on
Linux the build, unit tests, lint and a fuzz smoke; check it with
`actionlint`.
The binary (`make bin`, `build`, `install`) is built with `-tags yrx_fork`
and links the library statically, so it can be copied anywhere. A bare
`go build ./cmd/staticbench` needs `PKG_CONFIG_PATH` set to one of the
prefixes' `lib/pkgconfig` and links the shared library: use make.

## Working style

- Build only what the analyst picks from PLAN.md's roadmap. Do not start a
  roadmap item without being asked.
- When a control (a chip, a picker, a menu, a filter) gets new values or a
  new place, step through every value in every place it now appears, on a
  real sample, and look at what each one shows before calling it done. A
  value that empties or breaks the place it is offered in is not offered
  there. Testing that the control moves is not this check.
- Parsers must survive malformed input: fuzz-test every new parser and never
  panic on bad offsets.
- When a plan detail is marked "to confirm" or "verify" (YARA-X modules,
  size estimates), check it against the real
  library or tool and record the answer in the code or the commit.
