# Guide: from an empty home to a first rule

This is the path that gives staticbench its counts: add your corpora,
ingest them, analyze them, build the chaff filter, then write a rule and
publish it. The README covers install and a first look at one file.

Every step here can be done in a shell, as shown, or in the app under
Settings (`⚙` in the toolbar, or `,`). The welcome view of an empty home
names the next step you have not done.

Nothing on this path runs a sample. Files are hashed, copied or cloned into
the store, mapped read-only and parsed.

## 1. The home

Everything staticbench keeps is in one folder, `~/.staticbench`, or
`$STATICBENCH_HOME` when that is set:

| In the home | What |
| --- | --- |
| `index.db` | The corpus index: which sample has which rule hit and feature |
| `store/` | One copy of every ingested sample, named by sha256 |
| `rulesets/prod/` | Your published rules, a git repository |
| `rulesets/drafts/` | Rules in progress, one a file |
| `chaff/` | The goodware string filter's builds |
| `cache/` | Per-sample results; safe to delete |
| `cases/` | What you did to each sample: its cart and notes |
| `llm/` | The agent's answers you kept |
| `config.toml`, `ui.toml` | Settings you write (optional), and settings the app writes |
| `plugins/`, `themes/`, `profiles/` | Yours to add to |

The store holds live malware. Put the home where your samples are allowed
to be. On APFS the store is made of clones, so a corpus on the same volume
takes almost no extra space.

`staticbench storage` says what each part takes on disk.

## 2. Corpora

A corpus is a folder of files and a polarity: `mal` or `good`. Malware
corpora answer "who else has this?". Goodware corpora answer "is this in
clean files too?" and feed the chaff filter. You want both. Even a small
goodware corpus changes what the screen can tell you.

The files must be the files themselves. staticbench does not unpack
archives at ingest, so unzip your collections first.

### How to lay out a malware corpus

Any way you like. The folder is walked to the bottom and file names do not
matter: a sample is known by its sha256.

### How to lay out a goodware corpus

The first level of folders under the root is the grouping. staticbench
counts goodware by those folders and shows the split wherever a goodware
count is shown ("win11 2/10, none in macos-15"). The convention is one
folder for each operating system or product you collected from:

```
goodware/
  win11/
    System32/…
    Program Files/…
  win10-22h2/…
  macos-15/…
  ubuntu-24.04/…
  office-2021/…
```

- What is under each folder can be any depth.
- A file directly in the root belongs to no folder. It is still used, is
  counted under `(top)`, and the ingest warns about it once.
- A corpus with one folder or none gets no split.
- At most 64 folders are told apart.

A good first goodware corpus is the system folders of a clean install of
each OS you see malware for.

### Register them

```sh
staticbench corpus add mal-2026 /Volumes/samples/malware  --polarity mal
staticbench corpus add goodware /Volumes/samples/goodware --polarity good
```

Nothing is read yet. In the app: Settings → CORPORA. Adding a corpus there
ingests it and then analyzes it for you.

## 3. Ingest

```sh
staticbench corpus ingest mal-2026
staticbench corpus ingest goodware
```

Ingest walks the folder, hashes every file, puts new ones in the store and
registers them. It can be stopped and started again, and running it later
picks up only what is new. `--dry-run` only counts.

## 4. Analyze

```sh
staticbench corpus analyze
```

Analyze runs your published rules and the YARA-X modules (pe, elf, macho,
dotnet, lnk, dex) over every stored sample and posts what it finds to the
index. This is what puts a badge like `9m 2g` beside a row: nine malware
files and two goodware files have it.

- It runs in sandboxed worker processes, one for each performance core. A
  sample that crashes or hangs a worker costs that one sample, which is
  recorded and skipped.
- It is resumable. `--retry-errors` tries the failed samples again.
- `staticbench corpus health` gives a line per corpus: what is not analyzed
  yet, duplicates, missing files.

Strings are never indexed in bulk. A string's counts come from the chaff
filter and from background lookups when you put it in the cart.

## 5. Chaff

```sh
staticbench chaff build
```

The chaff filter is a compact record of the strings your goodware holds.
With it, a string that clean files have is dimmed and shows a goodware
count, and the STRINGS filter (`all`, `uncommon`, `no goodware`) has
something to work with. Strings that code builds at run time (stack, tight
and decoded strings) are never treated as chaff.

Build it again when your goodware has grown. Restart staticbench to load a
new build. `--budget 900MB` holds a build over a large goodware corpus to a
size; `--exclude-os <folder>` leaves a goodware folder out of the n-gram
tier.

## 6. Triage a file

```sh
staticbench open suspicious.bin
```

- **Evidence** (left) lists what was found, by kind: YARA-X, CAPA,
  FEATURES, STRINGS. Each heading has a filter chip; the default shows
  everything. `/` searches the whole panel.
- **Analysis** (centre) has eight views: `1` Hex, `2` Strings,
  `3` Structures, `4` Functions, `5` Dis, `6` Xrefs, `7` Common, `8` Diff.
- **Inspector** (right) says what the selected row is, its prevalence, and
  under that every corpus sample that shares it. `p` pins that list and
  moves the keys to it; space ticks samples for Common and Diff.
- **Status** (toolbar) is the ledger of the open: every step, what it
  found, and why a step did not run.

Without the screen: `staticbench triage <file>` prints the same evidence,
`--json` for a program to read, and `staticbench queue <folder>` gives a
line per file for a folder of unknowns.

## 7. A first rule

1. **Collect.** On a row worth detecting (a string, a feature, a run of
   bytes selected with `v` in Hex, a function), press `c`. It goes in the
   cart. Rare in malware and absent from goodware is what you are looking
   for: the badges tell you.
2. **Open Rules** (toolbar). The cart is on the left, and your rule in
   progress heads the list. The drawer under the list is the wizard: it
   has written a rule from the cart, and you can type in it.
3. **Tune.** In the cart, set how each item is used: one of N, required,
   a condition, or off, and a string's modifiers (`w w` wide, `w n`
   nocase, `w x` xor, `w b` base64).
4. **Test** with `T`. The rule is run on the sample, then on the malware
   corpora, then on goodware. You get true positives, false positives by
   goodware folder, near misses and scan time.
5. **Publish** with `P`. The rule is tested once more, written to
   `rulesets/prod`, committed to that git repository and indexed. From
   then on it decorates every file you open.

Rules have no `import` lines. Every rule compiles against the prelude,
`rulesets/prod/_global/prelude.yar`, which imports the approved modules;
`staticbench rule export --standalone` writes a rule with its imports for
use elsewhere.

Rules you already have come in with `staticbench rule import <path>` (or
`[+ import…]` on the Rules page), one rule per file. Run
`staticbench corpus reindex` afterwards to give them their counts.

From a shell the loop is `staticbench rule test`, `rule diff`,
`rule publish` and `rule profile`. `staticbench rule mutate -s <string>`
writes a rule over the ways a string is commonly hidden (reversed,
base64 at every alignment, stack strings and more).

## 8. Optional parts

- **FLOSS** for stack, tight and decoded strings: install it and it is
  found on `PATH`, or add an install in Settings. It runs once per file
  and is cached.
- **The agent**: ask a model about a span, a string, a function or a rule,
  through a coding-agent CLI you already have installed. It is off until
  you choose one in Settings. Read [AGENT.md](AGENT.md) first: it says what
  is sent.
- **Plugins**: [PLUGINS.md](PLUGINS.md) and `examples/plugins/`. A plugin
  runs only after you switch it on.
- **Themes and keys**: `staticbench theme` and `staticbench keys list`.

## When something is wrong

- `staticbench doctor` checks the install.
- The Status page says what happened to the file on screen.
- `--verbose` on any command prints the underlying error.
- [TERMINALS.md](TERMINALS.md) covers keys and mouse in each terminal.
