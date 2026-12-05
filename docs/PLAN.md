# staticbench: status and roadmap

This file holds three things: where the project is, what is known to be
missing, and what comes next. It stays short. What a change did is in its
commit message. How things work is in the code, `docs/adr/`,
`docs/PLUGINS.md` and the budget tests in `bench/`.

## Status

Built and in daily use by one analyst on macOS:

| Part | What it is |
| --- | --- |
| Corpus and index | Ingest, the sample store, the index of rule hits and features, prevalence, the goodware chaff filter |
| Triage | YARA-X rules and module features, native parsers (PE, ELF, Mach-O, .NET, LNK, OLE, RTF, PDF, ZIP), strings with FLOSS, pivots, the Status ledger |
| Rule loop | Cart, wizard, corpus tests, A/B diff, publish to `prod`, import, profile |
| Code analysis | Decoders for x86, x64, ARM and ARM64, function maps, recursive descent, xrefs, stack strings, masked code signatures |
| Depth | Transforms and recipes, carving, similarity, the commonality finder, diff |
| Plugins and CLI | View, engine and transform plugins; themes and keys; every view's content from the command line |
| Agent | Questions to a model through the analyst's local Claude Code, with no tools ([AGENT.md](AGENT.md)) |
| Hostile input | Fuzzed and bounded parsers, deadlines, memory limits, the sandboxed scan worker (ADR 0005), escaped output |

Not built: capa, and the triage report (see the roadmap).

## Known gaps

- **capa.** Not built. Evidence shows `capa: not enabled`.
- **Terminals not walked by hand.** The table in
  [TERMINALS.md](TERMINALS.md) is from each terminal's documentation and a
  pseudo-terminal run, not from each terminal's own window. A walk is
  welcome as a contribution; none is planned.
- **Install tried on one Mac.** The source build has not been run on a
  second, clean macOS machine.
- **FLOSS 4 tags.** The 4.0.0a2 wheel on PyPI ships Git LFS pointers for
  its tag data, so a pip install gives no tags until the data files are
  fetched. Decoder candidates and timings are kept for the session only,
  not with a cached result.
- **Agent.** Only Claude Code is offered. Codex is unchecked. Antigravity
  was checked and is not offered: one of its tools cannot be switched off.
- **App structure.** The TUI's App model is being split into feature
  controllers one at a time (ADR 0002). Begun, not finished.
- **Upstream reports not sent.** The YARA-X C API patch
  (`third_party/yara-x/`; until it ships upstream the build applies it); a
  terminal-escape finding for charmbracelet/x; the data race in
  `golang.org/x/arch`'s ARM64 decoder (`third_party/arm64asm/PATCH.md`).
- **Not measured yet.** ssdeep against libfuzzy; a masked-code chaff tier,
  to be measured on real goodware before it is built.
- **Display.** Mach-O section permissions come from the section flags, not
  the segment's protections; Go and Rust string literals outside PE come
  out joined; `evidence` and `triage` print no carved objects (carving
  runs in the TUI only); the commonality finder uses static strings only;
  no IL decoder for .NET methods; an LNK string's UTF-16 count can read as
  a leading letter.
- **Features with no place.** A FEATURES row jumps only where its value
  has bytes that are located. Still file-level: the YARA-X-only fields of
  ELF, Mach-O, .NET and LNK, and all of `dex.*`. Counts (`number_of_*`)
  have no place.
- **Strings.** Wide-string tables in little-endian data that do not rise,
  and tables that happen to end at a zero unit, are still listed. The XOR
  scan does not find UTF-16 text or bare names under longer keys.
- **Linux.** Not supported and not checked: it built and passed the unit
  tests when last tried. The scan worker has no sandbox there.

## Decided against

Do not offer these again.

- Executing, emulating, repairing or changing sample files in any way.
- Whole-program analysis, decompilation, FLIRT or function-hash databases,
  and hand-off to an external disassembler.
- Classic YARA or libyara. A second rule set beside `prod`.
- Team or server features.
- An LLM API client, API keys or provider plugins. The agent is the local
  CLI.
- Archive unpacking at ingest. Corpora come unpacked.
- More than one layout. A TLSH neighbour index.
- Flags and marks on rows. A malware-family field.

## Roadmap

Nothing below starts until the maintainer picks it. Every change passes
`make check`, updates the benchmark of any budget it changes, and is
followed by `make build`.

### For other people: macOS and open-source preparation

macOS is the supported platform (Linux built and ran the unit tests when
last tried, and nothing checks it). The install is a source build. The licence is Apache-2.0.

| Branch | What | State |
| --- | --- | --- |
| `oss/portable-build` | `make bootstrap` builds the YARA-X C library from source with the patch; `make install`; the binary links it statically | Done |
| `oss/first-run` | `staticbench doctor`; start-up warnings in the ledger and on the welcome view; a new home's Status is clean; the welcome view names the whole path | Done |
| `oss/macos-hardening` | The scan worker's sandbox is deny-default; `corpus analyze` runs one worker per performance core; no action has an alt key alone; `docs/TERMINALS.md` | Done; the terminals are not walked by hand (a known gap) |
| `oss/scrub` | Comments explain themselves without pointing at private history; `make check-public`, a leak scan in `make check` | Done |
| `oss/docs-legal` | README, `docs/GUIDE.md`, `docs/AGENT.md`, LICENSE, NOTICE, THIRD_PARTY, SECURITY, CONTRIBUTING; this file as a public roadmap | Done |
| `oss/ci` | A GitHub Actions check | Removed: there is no CI, and `make check` on a Mac is the gate |
| `oss/publish-kit` | This repository is the one that goes public: one history, private on GitHub for now | Done; making it public is the maintainer's |

### Waiting on the maintainer

- **capa**: upstream capa as a subprocess behind the capability-engine
  adapter, cached by sha256.
- **Push after publish**: `git push` of the rule repository after a
  publish. Undecided.

### Parked: the triage report

A report of a sample's triage, for when it is taken up, in this order:

1. A report schema (`triage-report/v1`), built and validated from the
   evidence, stored with the sample's case.
2. IOC candidates from string evidence, filtered by the chaff filter and
   defanged.
3. `staticbench report <file> [--json|--md]`.
4. A Report page beside Rules, with a parity test against the CLI.
5. An agent task that drafts the report, each claim citing evidence.
6. An exporter plugin kind, with an HTML example and a Google Docs
   example that keeps Google code out of the core.

### Parking lot

- staticbench's read-only tools served to the agent CLI over MCP, but only
  if one-shot answers prove too thin.
- More string mutations: API-hash constants and tolerant regex forms.
- Engine upgrades behind the existing adapters: a native Go capa matcher.
- A code n-gram chaff tier.
