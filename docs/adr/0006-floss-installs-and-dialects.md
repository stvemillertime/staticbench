# ADR 0006: FLOSS installs, dialects, and where FLOSS runs

- **Status:** accepted. Built Nov 23 2026: the setup, then FLOSS's own strings, tags and filters. Amended Nov 30 2026: every install runs, each in a slot of its own (see the amendment at the end, which replaces "the one in use", "Switching" and "On open and on demand").
- **Decided with the analyst:** Nov 23 2026. FLOSS is the analyst's to set up in Settings, runs on open by default, can be run again at any time, and never runs in indexing.

## Context

The strings slot already had a FLOSS adapter: upstream FLOSS as a subprocess for x86/x64 PE and shellcode, with its stack, tight and decoded strings as children of the strx keys. Three things were missing:

- **Where FLOSS lives.** It was set only by `--floss`. The probe ran once per process, and the binary's path was not in the cache key.
- **Which FLOSS.** The adapter spoke FLOSS 3.2's command line. FLOSS 4.0 (alpha) dropped `--only` for `--string-type` and dropped `--disable-progress`, so a 4.x install failed every run. The analyst's FLOSS-GO writes FLOSS 4's `-j` document, but its flags are its own.
- **When it runs.** Always on open, with no way to turn it off or run it again.

## Decision

**Installs.** ui.toml's `[floss]` holds the installs the analyst names in Settings (`[[floss.install]]`: name, path, optional args) and the one in use (`use`; `""` is `floss` on PATH). It also holds `on_open` (unset is on), `timeout` and `large_file` (`-L`). Settings writes them through the ui.toml writer; config.toml is never written. `--floss` and `--floss-timeout` still win for one run of open, triage, evidence and queue.

**Dialects.** An install is probed once per (path, mtime, size): `--version`, and `--help` when the version does not settle it. The flags were checked against each release's argparse:

| Dialect | Picked by | Command line | Limit | ELF |
| --- | --- | --- | --- | --- |
| `v3` | version 3.x, or `--only` in `--help` | `-j -q --disable-progress --color never -n N --only static stack tight decoded --format F -- PATH` | 16 MiB | no: static only, with a gap |
| `v4` | version 4+, or `--string-type` in `--help` | `-j -q --color never -n N --string-type static stack tight decoded language --format F -- PATH` | 64 MiB | yes, as `--format auto` |
| `go` | `--version` begins `floss-go` (FLOSS-GO) | `-j -q -color never -n N -only static,stack,tight,decoded,language -format F -- PATH` | 64 MiB (no `-L`: `large_file` only lifts the check) | yes |
| template | the install's `args` | the args, `{format}` and `{minlen}` filled in, then `-- PATH` | by its dialect (v4 when its help says nothing) | by its dialect |

The sample's path is always last, after `--`. A template that names `{path}` anywhere else is refused. `-L` is added to a dialect's flags when `large_file` is on; a template carries its own. FLOSS 4's own result cache is switched off in the child (`FLOSS_CACHE_ENABLE=0`, its other `FLOSS_CACHE_*` variables removed), next to the old denylist (`FLOSS_LOAD_VIV_WORKSPACE`, `FLOSS_SAVE_WORKSPACE`).

**The cache key.** `FLOSS.Config()` names the FLOSS version, a hash of the resolved path, the dialect, `-L`, a hash of the template and the timeout. Switching installs recomputes; switching back replays. `FLOSSAdapterVersion` is 4.

**Switching.** `FLOSS.Use` swaps the options under a mutex. Each run takes one snapshot of the options and the probe. Settings calls it through `SettingsOptions.SetFLOSS`. Open tabs are not rerun; their Strings chip says the run is stale.

**On open and on demand.** With `on_open` off, the TUI's open passes `floss` over (`engine.Hints.Pass`). The router then gives the strings slot to strx, and the pipeline keys that result apart (`,passed=floss`). Strx's gap says `static only (FLOSS not run on open)`. Run FLOSS (`ctrl+w f`, the Strings menu, the palette, the `[run FLOSS]` chip) resets the tab's strings slot and runs it again with nothing passed over, as the publish moment reruns YARA-X. The stack-string detector follows as on open.

**Coverage.** Coverage is the install's (`FLOSS.Info`, amended 2026-11-29). A go-dialect install (flogg) covers every buffer: it reads every processor and file type, and a file with nothing to deobfuscate costs it a fraction of a second. A v3 or v4 install covers PE, ELF and shellcode for x86/x86_64; an ELF under v3 gets static strings and the gap `FLOSS <version> has no ELF`. `Info` does no I/O: it reads the dialect of the last probe, which `buildEngines` and `SetFLOSS` start in a goroutine. Until that probe lands the adapter covers every buffer and `Run` answers a file its FLOSS cannot read with static strings and the gap `FLOSS <version> does not read <format>`. The first version declared x86 for every install, so flogg was never run on a PowerPC, ARM or MIPS ELF, a Mach-O or a script.

**Never in indexing.** `analyze.Engines` refuses `floss`, `strings` and `strx`, its default specs are YARA-X and features, and no package of analyze, ingest, upkeep or the scan worker constructs FLOSS (`TestFLOSSNeverIndexed`). Strings are never bulk-indexed.

## Consequences

- An analyst with FLOSS 3, a FLOSS 4 build and FLOSS-GO side by side picks one in Settings, and every result is cached per install.
- A fork whose `--version` and `--help` say nothing usable needs an `args` template in ui.toml. Settings shows why it cannot be used until it has one.
- FLOSS's output. Each of FLOSS's static strings is a `static` child of its string's Evidence, with FLOSS 4's tags (sanitised to `[#a-z0-9-]`), section and structure in Meta and a span over its bytes; an occurrence whose bytes are not the string is dropped. A string strx did not find is a new Evidence (Meta `source=floss`). Keys do not change. The Strings view's source chip lists the engines the strings name, and its tags, section and structure chips appear once an engine tagged or placed a string: no view knows FLOSS by name. `tags: floss` and `tags: interesting` are FLOSS's default rules and `--interesting`, judged per occurrence as FLOSS does (on 702ec405… with 4.0.0a2: 350 static strings and the decoded one, as `floss --interesting` lists). FLOSS's runtime and decoding-routine candidates are not evidence: the adapter keeps them for the session's last 64 runs (`FLOSS.Facts`) and the Inspector shows them; a cached result says to rerun for them.

## Amendment, Nov 30 2026: every install runs

One install ran, the one `use` named, and `on_open = false` skipped it. An analyst with flogg and FLOSS side by side saw the strings of one and never knew what the other would have found. The Status page counts strings by source, so the sources have to be there to count.

**strx is the strings slot.** `strings` is always strx: a file's static strings arrive at once, whatever FLOSS does. strx says nothing about deobfuscation any more (no `static only` gap).

**Each install is a slot and a source.** Every install that is on has an adapter in a slot of its own, `floss.<install>` (`adapters.FLOSSSet`, bound to the router after strx). floss on PATH is the install `floss`. An install's name is made a slot name by `adapters.FLOSSSource` (lower case, `a-z0-9-_`; a name another source of strings has gets `floss-` before it; two installs with one name are told apart with `-2`). That name is the `Source` of every Evidence and child the install sends, its step in the ledger (`strings.floss.<install>`), its column in the Status page's strings table and its value in the Strings view's source chip. `session.SourceLess` orders the sources: strx, the installs by name, stackstr, xorscan.

**What an install sends.** What FLOSS found and nothing else: the adapter no longer re-emits strx's static strings. It still runs strx over the buffer, to tell a string strx has (sent with children only) from one only FLOSS found (sent with its type). The store merges by key, so a string three sources found is one row with three sources.

**Order.** A string's first source is the first to send it, so the store is given strx's batches first: the router lists `strings` before the installs (the headless run applies batches in that order), and the TUI starts the installs when the strings slot has ended (`startFLOSS`). FLOSS's start is later by the milliseconds strx takes.

**Cache.** A result is keyed by its slot, so each install's is cached on its own (`FLOSSAdapterVersion` 8). Results cached under the old `strings`/`floss` key are not read again and age out of the cache.

**`use` and `on_open` are gone.** Both are still read from ui.toml, so an older file loads, and ignored. In their place each install has `off` (`[[floss.install]] off = true`) and floss on PATH has `path_off`. Settings → FLOSS shows them as the `on` column, and Enter switches the install under the cursor. A change takes the slots out of, or puts them into, the router for the next file opened; open tabs say `FLOSS changed · rerun`. `ctrl+w F` (next install) and `ctrl+w e` (on open) are gone with what they switched. `--floss` is still the one install of its run.

**Coverage, per install.** The router asks each install's `Info`: a FLOSS 3 or 4 install is not routed a Mach-O or an ARM ELF, and the ledger has it as an n/a row with why (`this FLOSS reads x86 and x86_64 PE, ELF and shellcode; this is …`). An install that is missing, over its size limit or timed out is a partial row and a gap of its own slot; one that crashed is a failed row. None of these touches strx's strings.

**What waits for FLOSS.** The stack-string detector's fold against FLOSS's strings, `foldEncoded` and the XOR scan's `scannedAt` read the store's entries whatever slot sent them, so they wait until strx and every install have ended (`triage.StringsEnded`, the TUI's `stringsSettled`). `FlossRan`, which read the strings slot's gaps and said yes after a crash, is gone: a FLOSS built a string when the string has a stack or tight child from one.

**Run again.** `ctrl+w f` runs every install that is on again on the tab's file; the Status page's rerun (`ctrl+w u`) on an install's row runs that one. Either drops what the detectors folded against the old result and applies it again when the sources have settled.
