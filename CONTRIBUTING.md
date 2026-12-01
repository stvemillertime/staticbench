# Contributing

Thank you for looking. A few rules here are not negotiable, because this
repository is used next to live malware. They come first.

## The rules

1. **No samples, ever.** Do not commit, attach or link real malware or
   real goodware binaries: not in a test, an issue, a pull request or a
   gist. Test files are made by code in `testdata/gen/` (synthetic PE, ELF,
   Mach-O, LNK, OLE and the rest, built by Go) or are a few hand-written
   bytes in the test itself.
2. **Nothing runs a sample.** No test, tool or feature may execute,
   emulate or `go run` against one. Samples are opened read-only and
   parsed.
3. **No sample bytes over the network** from tests or tooling.
4. **No hashes, names or paths from real work.** No sha256 of a real
   sample, no malware names from your cases, no host names, user names or
   home folders. `make check-public` scans for the generic forms of these
   and fails the build. If you keep private terms of your own to scan for,
   put them one expression a line in `.check-public.deny`, which is
   git-ignored.

## Building and checking

Set up as in the README (`make bootstrap`, or `make bootstrap-dev` to also
build the unpatched YARA-X library the tests prefer and `yr`, YARA-X's
command-line tool, which some tests compare with and skip without). Then:

```sh
make build            # every package, then the binary
go test ./...         # unit tests; no corpus needed
make check            # what a change must pass
```

`make check` is build, vet (for Intel too, on Apple Silicon), lint
(`golangci-lint`), the leak scan, the tests, the tests again under the race
detector, and the example plugins.

A pull request is checked by `.github/workflows/check.yml`: `make check`
and `make check-fork` on an Apple Silicon Mac (set up by `make
bootstrap-dev`), and on Linux (set up by `make bootstrap`) the build, the
unit tests, vet, lint and every fuzz target for a few seconds. The
performance budgets do not run there (`STATICBENCH_BUDGETS=off`): a shared
runner's time is not the budget's. A change to a budgeted path is timed
with `make check` on a Mac of your own. A change to the workflow is checked
with `actionlint`.

Other targets:

| | |
| --- | --- |
| `go test -run TestGolden ./...` | The golden frames of the views and reports |
| `go test -bench . ./bench/` | The performance budgets |
| `make fuzz FUZZTIME=60s` | Every fuzz target for a minute each; `FUZZ=<pattern>` picks some |
| `make check-fork` | The YARA-X adapter against the patched C library |
| `make bin OUT=/tmp/sb` | Only the binary, somewhere else |

Use `make`, not a bare `go build ./cmd/staticbench`: the Makefile points
cgo at the YARA-X library and links it statically.

### Tests that need a private corpus

The `gate*` targets and the `bench/gate_*_test.go` tests measure the real
thing: a real home with real corpora, an index of several gigabytes and
named real files. They are driven by `STATICBENCH_GATE_*` environment
variables and **skip when those are not set**, which is the case for you
and for CI. You are not expected to run them. If your change needs one
re-run, say so in the pull request.

## What a change needs

- **A parser** survives malformed input. Add a fuzz target for anything
  that reads a new structure, never index with an offset you did not
  check, and keep to the output budget. A generator in `testdata/gen/`
  makes the files its tests read.
- **A budgeted path** that gets slower updates its benchmark in `bench/`
  and says why. The budget constants there are the budgets.
- **An action in the TUI** is reachable by a key, by the mouse (a click or
  the right-click menu) and from the command palette. All three, or none.
- **A word, letter or mark a view draws** that is not the sample's own
  data gets an entry in `internal/tui/glossary.go`, so hovering it and
  `F1` explain it.
- **Colours** come from the theme. Sample text is drawn through the
  theme's escaping helpers, never raw.
- **A new step of an open** (a processor, a subsystem) adds its record to
  the ledger in `internal/triage`, so the Status page and `triage` show
  it. Finding nothing is a count of zero, not a missing row.
- **Golden frames** change only on purpose. Regenerate them, read the
  diff, and include it.
- **Design decisions** that constrain later work go in `docs/adr/`.
  `docs/PLUGINS.md` is the plugin contract: change it with the code.

The architecture tests (`internal/archtest`) enforce the import rules:
views reach no storage or engine package, files are written in place only
through `internal/fsutil`, and so on. If one fails, the test's message
names the rule and the ADR.

## Scope

staticbench is a single analyst's static workbench. These were decided
against, and a pull request for one will be declined:

- executing, emulating or repairing samples;
- whole-program analysis, decompilation, function-signature databases, or
  hand-off to an external disassembler;
- classic YARA or libyara (it is YARA-X only), and rules with `import`
  lines;
- team or server features;
- an LLM API client, API keys or provider plugins (the agent is the local
  CLI, with no tools);
- unpacking archives at ingest.

[docs/PLAN.md](docs/PLAN.md) has the known gaps and the roadmap. For
anything larger than a fix, open an issue first.

## Style

- Go, formatted by `gofmt`, clean under the repository's `golangci-lint`
  configuration.
- Comments say why, in plain sentences. No ticket numbers or branch names
  in comments: they mean nothing to the next reader.
- Commit messages say what changed and why, and what was measured or
  checked on a real run.

## Licence

By contributing you agree that your contribution is licensed under the
Apache License 2.0, as the rest of the project is ([LICENSE](LICENSE)).
Code you bring from elsewhere must be under a compatible licence and be
listed in [THIRD_PARTY.md](THIRD_PARTY.md).
