# ADR 0005: hostile input — what a sample can do to staticbench, and where each part of the work runs

- **Status:** accepted and built (Nov 22 2026), after the parsers' budgets, the panic net, the deadlines and the agent's fence.
- **Decided with the analyst:** Nov 22 2026. A supervised, sandboxed worker process runs the batch paths. The TUI stays in-process, protected by the panic net and the deadlines.

## Context

Every file staticbench opens may have been built to attack it. The attacker does not need code execution to win. It is enough to:

- **crash** the process,
- **hang** it,
- **exhaust** its memory, or
- **steer** something that acts on what it reads (the terminal, the clipboard, the agent, a plugin).

Go is memory-safe, so a bug in staticbench's own parsers is a crash or a hang, not code execution. YARA-X is different. Its C API and its Rust code run inside the process through cgo. A fault there (a bug, a SIGBUS on a truncated mapping) is a signal that no `recover` catches, and a scan stuck inside a C call ignores every context. Before the worker, one such sample ended a whole `corpus analyze` over 588,878 files. With the panic net's marker, the resumed run then skipped that sample and ran into the next one.

## Threat model

| Threat | How a sample does it | What holds it |
| --- | --- | --- |
| **Crash in Go** | A bad offset or a nil table in a parser, a transform or a decoder | The panic net: `guard.Call` around every engine run, TUI command, Queue file, analyze sample and ingest file. `buffer.Guard` turns a fault on a mapping into an error. Every parser is fuzzed. |
| **Crash in cgo** | A fault inside YARA-X (the rules scan, the fork's module outputs), or a SIGBUS on a mapping YARA-X reads | **The scan worker** (this ADR) for the batch paths. The in-flight marker (`cache/inflight`) is the backstop for the in-process paths: the next run records the sample `crashed` and skips it. |
| **Hang** | A table that names one range 65,535 times, a loop count read from the file, a regex that backtracks | The parsers' output budgets. The ctx checks in the long loops and the 60 s sample deadline, `[limits] sample_timeout`. YARA-X's own scan timeout. **The worker's kill** for a hang nothing checks: the sample's deadline plus a 5 s grace. |
| **Memory** | A size field in the gigabytes, millions of small matches, a decompression bomb | The parsers' budgets. 10,000 matches per pattern. Decompression limits. `yr dump` capped at 256 MiB. The memory gate on opens and passes, and `[limits] memory_mb`. **The worker's polled memory limit**, `[limits] worker_memory_mb` (4096 by default). |
| **Injection** | Names and strings holding terminal escapes, OSC 52, bidi controls, or lines a model reads as instructions | `theme.Clean`/`termsafe` and the views' escapes for the terminal. The agent's fence and quoting, with injection evidence. `cart.Quote` and the rule meta literal for rule text. The CLI's text is escaped to a pipe or a file as to a terminal (`--raw` opts out), its JSON writes C0, C1, DEL and the hidden runes as `\u` escapes (`termsafe.JSON`), a copy of several lines says so, and staticbench warns when run as root. |
| **Escape by a compromised worker** | Code execution inside YARA-X | On macOS the worker runs under `sandbox-exec` with a deny-default profile: no network, no file but its own folder, its binary and the system's libraries, no program but itself and `yr`. On Linux it sets `PR_SET_NO_NEW_PRIVS` and its rlimits. It is given descriptors, never paths. |

## Decision

### What runs where

**In the worker** (`staticbench worker`, `internal/worker`), for the batch commands:

| Command | What runs in the worker |
| --- | --- |
| `corpus analyze` / `reindex`, and the Settings sweep | The format sniff, the YARA-X rules run and the features run (module outputs and the native features). |
| `corpus ingest`, and the Settings sweep | The format sniff. |
| `rule test`, the wizard's test, the Library's test all, `rule diff`, `rule scan` | The corpus stage: one scan per file. |
| `rule profile`, the Library's time column | Every timed scan, timed inside the worker. |
| `queue`, the Queue page | The YARA-X slots of each file's triage. |

**In the process:**

- **A tab's own sample**: its open, its views, its jobs and commands, the agent. The TUI is unchanged. These are protected by the panic net, the deadlines and the memory gate.
- **The native Go work of the Queue's triage**: strx, the code steps, the digests. Go can contain these itself.
- **A rule test's sample stage**: the open sample and its few reference files.
- **An engine plugin**: it already runs in a process of its own.
- **A derived buffer**: it has no file to give the worker.
- **The index and the result cache**: every write. The worker writes nothing anyone else reads.

### The worker

- **Supervision.** The worker is started through `internal/plugin`'s supervisor: `plugin.Start` with a `Program` of staticbench's own, so it runs where it is and is not copied. That gives it:
  - JSON-RPC over stdio (`internal/rpc`),
  - its own process group,
  - the polled memory limit,
  - a kill when a call outlives its time.
- **Samples by descriptor.** The host opens each sample read-only with `O_NOFOLLOW` (`buffer.OpenFile`) and sends the descriptor over a unix datagram socket (`SCM_RIGHTS`). That socket is the worker's one extra file. Pooled workers live across many samples, so a per-sample descriptor cannot travel in `ExtraFiles` itself. The worker maps what it receives.
- **Rules by descriptor.** A pool's compiled rules travel the same way: serialized once per run into an unlinked temporary file (the `.yrx` form), loaded once per worker, and kept by the pool's number. A worker holds 8 sets at most, the least recently used dropped first.
- **Answers.** Evidence and matches come back gob-encoded inside the JSON answer. JSON would replace a sample's invalid UTF-8.
- **One fault costs one sample.** A worker that crashes, runs past its deadline or goes over its memory is gone. Its sample's run is recorded `crashed`, or `timeout` for a deadline (`index.RunTimeout`, new). The sample's other engines are not tried, the next sample gets a new worker, and `--retry-errors` tries the sample again. A Queue row says why it failed, and a scan counts the file as an error or a timeout.
- **Pool size.** Each command runs as many workers as it has analysis workers: for `corpus analyze`, one for each performance core, 12 at most (`analyze.DefaultWorkers`, where the measurements are). A worker is replaced after 20,000 calls.

### The decided limits

| Limit | Value | Where |
| --- | --- | --- |
| A sample's deadline in a worker | 60 s, `[limits] sample_timeout` | `worker.Config.Timeout` |
| The kill after it | 5 s grace | `worker.DefaultGrace` |
| A worker's memory (physical footprint, polled every 100 ms) | 4096 MiB, `[limits] worker_memory_mb` | `worker.DefaultMemoryMB` |
| Descriptors | 256 | `RLIMIT_NOFILE` |
| A file written (yr dump's copy of a sample) | 4 GiB | `RLIMIT_FSIZE` |
| Core files | none | `RLIMIT_CORE` 0 |
| Address space, Linux only | 64 GiB | `RLIMIT_AS` |
| An answer | 256 MiB | `worker.MaxMessage` |
| CPU | none | Not `RLIMIT_CPU`: it counts a pooled worker's whole life. The deadline bounds each call instead. |

`[limits] in_process = true` runs the batch paths in-process, as before the worker, for a look at a problem in the worker itself.

### The sandbox (macOS)

The profile is `internal/worker/sandbox.sb`, embedded in the binary and given its paths with `sandbox-exec -D`. Since Nov 30 2026 it is `(deny default)`: everything is refused but what it allows.

- `(import "system.sb")`: Apple's own list of what any program needs to start (the system's libraries and dyld's cache, `/dev/null`, `/dev/urandom`, sysctl reads, the log service). It is imported, not copied, so it is the list of the macOS the worker runs on.
- `(deny network*)`, which also takes back the one socket the import allows (syslog's).
- The worker's program and `yr` can be read and run. Nothing else can be run.
- The worker's own temporary folder can be read and written. Nothing else can be written but `/dev/null`.
- The folders above the program, `yr` and the temporary folder show their names and dates (`file-read-metadata`), not what is in them: a path is walked down from the root.
- The libraries the program has loaded from outside the system can be read, by the names the loader opens them by (the YARA-X C library on a build that links it dynamically, wherever it is installed; `make bin` links it statically and there are none).
- `/dev/stdin` can be followed (it is a link to `/dev/fd/0`): `yr dump` is told to read it.

What it refuses that the first profile (`(allow default)` with three denials) let through: reading any file outside the home (other volumes, `/private/tmp`, the account's own temporary folder, `/Library`, `/etc`), the names and dates of the home's files, running any program, writing to `/dev/tty` (the analyst's terminal), and every Mach service, IOKit device and preference that `system.sb` does not name.

`sandbox-exec` is deprecated but still works. Checked on macOS 27.2.1 (Darwin 27) on Nov 30 2026:

- `TestSandbox`: a connection to 127.0.0.1, a write and a read outside the worker's folder, and running `/bin/echo` are refused; a write in the worker's folder works; the same probe without the sandbox does all five.
- `TestSandboxYrDump`: `yr dump` reads a file from `/dev/stdin` under the profile.
- `corpus analyze` over 2,342 real samples (692 MB, prod rules) posts the same keys under the sandbox as in-process, on the static fork build and on the stock build with `yr dump`: 515,417 feature postings and 2,437 rule postings, no errors.

What the worker starts (`yr dump`) is under the same sandbox.

With no `sandbox-exec` the workers run with their rlimits alone, and that is said, never silent: `staticbench doctor`'s sandbox line, a `sandbox` part of the ledger's startup step (and the welcome view) in the TUI, and a warning on standard error before a batch command's run.

## Left out on purpose

- **Integrity checks on the `.yrx`, wasm and result-pack caches.** Only someone who can already write to `~/.staticbench` can poison them, and no sample can reach that path. Such a writer can already change the rules, the index and staticbench's settings.
- **The TUI's own sample in a worker.** A tab's views read the mapping directly at 16 ms a keystroke. The analyst decided the TUI stays in-process.
- **Native Go engines in the worker** (strx, the code steps). The panic net and the deadlines contain Go. Moving them would cost a round trip per file for what is already contained.

## Consequences

- A YARA-X fault, a hang no context reaches, or a runaway costs one sample in every batch path, never the run.
- Analyze over a fixed set of 800 real samples (209 MB, prod rules, the fork build): **380 and 365 samples/s in workers**, against 421 and 439 on main and 412 and 440 in-process on this branch. That is about 13% for the round trips, and the postings are identical (92,252, one digest). Ingest is unchanged at 1.8–2.2 s.
- The analyze budget tests have worker variants with the same budget of 20 samples/s:
  - mixed corpus: 67/s in workers, 95/s in-process,
  - 2 MB PEs: 36/s in workers, 48/s in-process.

  Most of the gap is fixed start-up: each worker loads the 10,000-rule budget set, about 0.35 s.
- Tests: `workertest` makes a test binary its own worker. `testdata/gen.WorkerHostile` markers stand for a crash, an exit, a hang, a runaway and a sandbox probe. Analyze, ingest, scan and the queue each show that such a sample costs that sample alone.
