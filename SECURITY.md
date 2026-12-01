# Security

staticbench opens files that were built by people who would like to harm
whoever opens them. This page says what it does about that, what it does
not do, and how to report a problem.

## Reporting

**Never attach or link a malware sample to a report, public or private.**

- A crash, hang or runaway on some file is a bug. Open an ordinary issue
  with the command, the output with `--verbose`, `staticbench version`,
  and the file's **sha256, size and format** only. If the file is not
  public, describe the structure that triggers it (which table, which
  field, what value). A generator in `testdata/gen/` or a fuzz input that
  reproduces it is the best report there is.
- Something worse (code execution, a sandbox escape, a way for a sample
  to write outside the home, to reach the network, to drive the terminal
  or to steer the agent): report it privately through the repository's
  security advisories ("Report a vulnerability"), not in a public issue.

There is no bounty. You will get an answer, a fix and credit if you want
it.

## What a sample can try, and what holds it

A sample does not need code execution to win. It is enough to crash the
tool, hang it, exhaust memory, or steer something that acts on what it
reads. The full threat model is
[docs/adr/0005-hostile-input.md](docs/adr/0005-hostile-input.md); in
plain words:

| A sample tries to | What holds it |
| --- | --- |
| **Run** | Nothing runs or emulates a sample. Files are opened read-only and mapped. No feature writes to a sample. |
| **Crash a parser** | The parsers are Go, so a bug is a panic, not memory corruption. Every panic on a sample's bytes becomes that sample's error. Every parser has fuzz targets and is held to an output budget. |
| **Crash native code** | YARA-X is Rust and C inside the process. For corpus-wide work (ingest, analyze, rule tests, the Queue) it runs in a separate worker process: a crash there costs one sample, which is recorded and skipped. |
| **Hang** | Every sample has a deadline (60 s by default), the long loops check it, and a worker that ignores it is killed. |
| **Exhaust memory** | Parser budgets, caps on matches and decompression, a memory check before a large open, and a memory limit on each worker. |
| **Drive your terminal** | A sample's text is escaped wherever it is drawn, printed, piped or copied: control characters, escape sequences and bidirectional controls show as visible escapes. `--raw` turns that off for output a program reads. |
| **Steer the agent** | Sample content reaches a model only inside marked data blocks, the model has no tools, and text that addresses a model is listed as evidence. See [docs/AGENT.md](docs/AGENT.md). |
| **Break out of the worker** | On macOS each worker runs under `sandbox-exec` with a deny-by-default profile: no network, no file outside its own temporary folder, no program but itself and `yr`. It is handed open descriptors, never paths. |

## What is not covered

Be clear about these before you rely on the above.

- **The file on screen is parsed in the main process.** The sandboxed
  worker is for batch work. A tab's own sample is protected by the panic
  net, the deadlines and the memory check, and its YARA-X scan runs
  in-process. A memory-safety bug in YARA-X reached by the file you opened
  by hand is not contained by a sandbox.
- **Linux has no sandbox.** Workers there have resource limits and
  `no_new_privs` only. Linux is not a supported platform.
- **`sandbox-exec` is deprecated by Apple.** It works on macOS 27. If it
  is missing, workers run with resource limits alone and staticbench says
  so at start-up and in `staticbench doctor`; it is never silent.
- **FLOSS and plugins are other people's programs.** FLOSS is run on the
  sample as a separate process with a time limit and is not sandboxed by
  staticbench. A plugin runs only if you switch it on, reads sample bytes
  through the host and is never given a path, but is otherwise an ordinary
  program with your privileges. Read a plugin before you enable it.
- **The home is trusted.** Anything that can write to `~/.staticbench`
  can change your rules, index and settings. The caches there are not
  integrity-checked.
- **The store is live malware on disk.** staticbench does not encrypt,
  defang or quarantine it. Other software on the machine (indexers,
  backup, antivirus) will see those files.
- **A generated rule is text you should read.** A rule is built from
  sample content, quoted and escaped for YARA-X, and is only ever compiled
  with an allow-list of modules. It is still your rule: read it before you
  ship it somewhere else.

## Using it safely

- Work on a machine or VM meant for malware, as you would with any
  analysis tool. Static does not mean harmless: the files are still there
  to be double-clicked by something else.
- Do not run staticbench as root. It warns if you do.
- Keep the agent off for samples that must not leave the machine.
- Run `staticbench doctor` after an OS upgrade to see that the sandbox is
  still there.
