# staticbench

staticbench is a terminal workbench for static malware triage and YARA-X
rule writing. You open a file, it shows you what is in it and how common
each thing is in your own malware and goodware, and you turn the rare things
into a tested YARA-X rule without leaving the screen.

It never runs a sample. Files are mapped read-only and parsed.

![A PE open in staticbench: evidence on the left, hex in the centre, the Inspector with prevalence and the samples that share a rule hit](docs/img/triage.svg)

## What it does

- **Evidence with prevalence.** YARA-X rule hits, YARA-X module features,
  strings and native parser output are one list. Each row carries a badge:
  how many of your malware and goodware files have the same thing (`9m 2g`).
- **Pivots.** Select a row and the Inspector lists every corpus sample that
  shares it. Tick samples to see what they have in common, or diff two.
- **Strings that matter.** A chaff filter built from your goodware dims the
  strings every clean file has. Stack, tight and decoded strings come from
  FLOSS when it is installed, and a native scan finds addresses and URLs
  under XOR keys.
- **Code on demand.** Hex, structures, functions, disassembly and xrefs for
  PE, ELF and Mach-O (x86, x64, ARM, ARM64), one function at a time. There
  is no whole-program analysis and no decompiler.
- **The rule loop.** Put evidence in the cart, let the wizard write the
  rule, test it against both corpora, compare variants, and publish it to
  your rule set, which is a git repository.
- **A ledger.** The Status page says what every processor did to the file:
  ran, found nothing, failed, or does not apply, and why.
- **Plugins.** A view, an engine or a transform of your own, as a separate
  program or a WebAssembly module ([docs/PLUGINS.md](docs/PLUGINS.md)).
- **A CLI.** `triage`, `evidence`, `queue`, `rule test` and the rest print
  what the screen holds, as text or JSON.

| | |
| --- | --- |
| ![The Strings view](docs/img/strings.svg) | ![The Rules page](docs/img/rules.svg) |
| Strings, with goodware counts | Rules: the library and a rule's text |

![The Status page: every step of an open with its state](docs/img/status.svg)

The screenshots are the real program in a pseudo-terminal
(`tools/keylat`), on files made by `cmd/sbgen`. Nothing in them is malware.

## Where it runs

macOS is the supported platform: Apple Silicon first, Intel builds. Linux
is not supported and not checked: it built and passed the unit tests when
last tried, and the scan worker has no sandbox there. There are no binary releases. You build it from source.

It needs a terminal with 256 colours and mouse reporting.
[docs/TERMINALS.md](docs/TERMINALS.md) has the settings for Terminal.app,
iTerm2, Ghostty, kitty and WezTerm.

## Install

You need:

- Go 1.27 or newer
- Rust, installed with [rustup](https://rustup.rs)
- cargo-c: `cargo install cargo-c --locked`
- pkg-config: `brew install pkg-config`
- git and a C compiler: `xcode-select --install`

Then:

```sh
git clone <this repository> staticbench
cd staticbench
make bootstrap    # builds the YARA-X C library from source (once, a few minutes)
make install      # builds staticbench and puts it in ~/.local/bin
staticbench doctor
```

`make bootstrap` fetches YARA-X 1.25.0, applies one small patch
(`third_party/yara-x/`) and installs the library under
`~/.local/yara-x-fork`. Nothing is installed anywhere else and nothing
needs `sudo`. The staticbench binary links the library statically, so it
can be copied to another folder or another Mac of the same architecture.

`make install PREFIX=/somewhere` installs to `/somewhere/bin`.
`staticbench doctor` checks the build, YARA-X, git, the home folder, FLOSS,
the sandbox and the terminal, and each failing line says the fix.

Optional: [FLOSS](https://github.com/mandiant/flare-floss) for stack, tight
and decoded strings (`pipx install flare-floss`). staticbench finds it on
`PATH`, or you name an install in Settings. Without it the static strings
are still read. The source also knows a tool called flogg: a private
FLOSS-compatible tool that is not published. Ignore it.

## The first five minutes

Everything staticbench keeps is under `~/.staticbench` (or
`$STATICBENCH_HOME`). The first run creates it.

Make a harmless file to look at. `sbgen` writes synthetic programs that are
valid enough to parse and do nothing:

```sh
go run ./cmd/sbgen pe /tmp/sample.exe
staticbench open /tmp/sample.exe
```

- The left panel is **Evidence**, the centre is **Analysis** (Hex, Strings,
  Structures, Functions, Dis, Xrefs, Common, Diff), the right panel is the
  **Inspector**.
- Click a row in Evidence, or press `n`. The centre jumps to its bytes and
  the Inspector says what it is.
- Press `2` for Strings and `1` to come back to Hex.
- Click **Status** in the toolbar to see what ran.
- `?` lists the keys, `F1` explains whatever is under the cursor, and `:`
  opens the command palette. Everything can also be clicked, and
  right-click opens a menu.
- `ctrl+q` quits.

With no corpus every count is empty. That is fine for a look. To see counts,
pivots and the rule loop on generated files:

```sh
go run ./cmd/sbgen corpus /tmp/sbdemo
staticbench corpus add demo-mal  /tmp/sbdemo/mal  --polarity mal
staticbench corpus add demo-good /tmp/sbdemo/good --polarity good
staticbench corpus ingest demo-mal
staticbench corpus ingest demo-good
staticbench corpus analyze
staticbench chaff build
staticbench open /tmp/sbdemo/mal/<any file>
```

[docs/GUIDE.md](docs/GUIDE.md) goes through the same path with your own
corpora, and on to a first rule.

## Safety

staticbench is made to be pointed at live malware, so:

- **Nothing is executed or emulated.** A sample is opened read-only, mapped
  and parsed. No feature changes or repairs a sample.
- **Every file is treated as an attack on the tool.** Parsers are fuzzed
  and bounded, every sample has a deadline and a memory limit, and corpus
  scans run in a sandboxed child process with no network.
  [SECURITY.md](SECURITY.md) says what that does and does not cover.
- **A sample's text is escaped** before it reaches your terminal, a pipe or
  the clipboard.
- **Nothing leaves your machine** unless you ask the agent a question.
  [docs/AGENT.md](docs/AGENT.md) says exactly what is sent then.
- **This repository holds no malware.** Test files are generated by code in
  `testdata/gen/`.

Handle your samples as you would with any other tool: in a place meant for
them, and not on a machine you cannot afford to lose.

## Documents

- [docs/GUIDE.md](docs/GUIDE.md): corpora, ingest, analyze, chaff, a first rule
- [docs/TERMINALS.md](docs/TERMINALS.md): terminal settings on macOS
- [docs/PLUGINS.md](docs/PLUGINS.md): the plugin contract; `examples/plugins/` has three
- [docs/AGENT.md](docs/AGENT.md): what the agent sends to a model provider
- [docs/adr/](docs/adr/): the design decisions
- [docs/PLAN.md](docs/PLAN.md): known gaps and the roadmap
- [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md)

## Licence

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE).
[THIRD_PARTY.md](THIRD_PARTY.md) lists the code staticbench includes or is
derived from, and its dependencies.
