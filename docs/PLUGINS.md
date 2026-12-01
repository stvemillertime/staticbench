# Writing a staticbench plugin

A plugin is a program of your own that adds something to staticbench: a
**view** (a tab of its own), an **engine** (evidence it finds in a file) or a
**transform** (bytes in, other bytes out). staticbench starts the program,
talks to it in JSON-RPC 2.0 over its standard input and output, and stops it.
Any language that can read and write lines of JSON works.

This document is the whole contract: where a plugin lives, its manifest, the
wire format, the handshake, what a plugin may ask of staticbench, and what
gets it stopped. `examples/plugins/` has a plugin of each kind that was
written from this document, to read and to copy: a view (`entropy-map`), an
engine (`hidden-pe`) and a transform as a WebAssembly module (`xtea`).

> **What this version runs.** The host is built: discovery, the manifest, the
> handshake, the host methods, the limits and the supervision described here.
> **Transforms run**: one that is switched on is a step in recipes, as a
> program (`transform.apply`) or as a WebAssembly module. **Engines run**: one
> that is switched on is asked `engine.analyze` for each file that is opened,
> and what it emits is evidence like any other. **Views run**: one that is
> switched on is a tab of Analysis, drawn from the rows it answers
> `view.render` with.

## Quick start

```sh
staticbench plugin new view my-view      # writes ~/.staticbench/plugins/my-view/
cd ~/.staticbench/plugins/my-view
go build                                 # makes the program plugin.toml names
staticbench plugin check my-view --run   # starts it and shakes hands
```

Then in the app: Settings (`,`), PLUGINS, Enter on the plugin's row. That
switches it on, starts it once and writes under the row whether it answered.

`plugin new <view|engine|transform> [name]` writes three files: `plugin.toml`,
a `main.go` with the handshake and the JSON-RPC plumbing on the standard
library alone, and a `go.mod` with no dependencies. `--dir DIR` writes
`DIR/<name>` instead of into the plugins folder. Nothing is ever overwritten.

A view's `main.go` already answers `view.render` and `view.event` (it draws
a hex dump of the start of the file, each offset a jump, until you write
yours): once it is on, open a file and click the tab with the plugin's name
in the middle panel, or press `g Y`.

An engine's `main.go` already answers `engine.analyze` (it emits one
evidence, the file's first four bytes, until you write yours): once it is on,
open a file and look under FEATURES in the Evidence panel, or run
`staticbench evidence <file> --kind feature`.

A transform's `main.go` already answers `transform.apply` (it XORs with a key
until you write yours), so once it is on, select bytes in the app, press
`g X` and type `plugin.my-transform(key=0x41)`. `plugin new transform --wasm`
writes the same transform as a WebAssembly module instead:

```sh
staticbench plugin new transform my-wasm --wasm
cd ~/.staticbench/plugins/my-wasm
GOOS=wasip1 GOARCH=wasm go build -o my-wasm.wasm
staticbench plugin check my-wasm         # reads and compiles the module; runs none of it
```

## Where a plugin lives

`<home>/plugins/<name>/`, where `<home>` is `~/.staticbench` (or
`$STATICBENCH_HOME`). The folder is the plugin: its `plugin.toml`, its program
and whatever else it needs. Folders whose names start with `.` or `_` are
skipped. A folder that cannot be used (no manifest, a mistake in it, a program
that is not built) is still listed, in Settings and by `staticbench plugin
list`, with what is wrong.

To install a plugin that was built somewhere else, copy its folder there (or
make a link to it: a linked folder is read like any other). staticbench reads
two things in it, `plugin.toml` and the file `entry` names; the source, a
`go.mod` and anything else may stay or be left out. The folder's name must be
the manifest's `name`. A plugin that is installed is off: switch it on in
Settings.

```sh
cd examples/plugins/entropy-map && go build     # makes ./entropy-map, the manifest's entry
cp -R . ~/.staticbench/plugins/entropy-map
staticbench plugin check entropy-map --run
```

## Switched on, or not started

A plugin is somebody's program and it is handed bytes of malware samples. So
an installed plugin does **nothing** until it is switched on, on the Settings
screen. The names that are on are kept in `ui.toml` (`plugins = ["my-view"]`).
If a plugin's folder is removed, its name is dropped from that list, so a
folder that later appears under the same name starts off.

`staticbench plugin check <name>` starts a plugin only if it is on, or when
you pass `--run`. No sample is given to a plugin during a check.

What the switch does not do: it does not sandbox an `exec` plugin. The program
runs as you, and can read your files and use the network like any program you
run. Read a plugin before switching it on. A `wasm` transform is different: it
gets its input bytes and nothing else, no file system, no network, no
environment and no clock (see "A transform as a WebAssembly module").

Being switched on starts nothing by itself. A transform's program is started
the first time a recipe uses its step, and a module is run once per step. An
engine's program is started the first time a file is opened that it covers.
A view's program is started the first time its tab is shown.

## The manifest: plugin.toml

```toml
name    = "xor-bruteforce"   # required; must be the folder's name
version = "0.3.1"            # required; letters, digits and . + - _
about   = "Tries every XOR key of a length"   # one line, shown in Settings
kind    = "transform"        # required: "view", "engine" or "transform"
runtime = "exec"             # required: "exec" (a program) or "wasm" (transforms only)
entry   = "xorbf"            # required: the program or the .wasm module, a path inside this folder
api     = "1"                # required: the protocol version, "1"

[limits]
memory_mb  = 256             # default 256, at most 4096
timeout_ms = 5000            # default 5000, at most 600000 (ten minutes)

[ui]
menu     = "Transform/XOR brute force"   # a transform's name in the bytes menu and the palette
shortcut = "x b"

[[params]]                   # values the analyst gives a transform
name    = "key_len"
type    = "int"              # "int", "float", "bool", "string" or "bytes"
about   = "Key length in bytes"
default = 1
min     = 1                  # min and max: int and float only
max     = 16

[engine]                     # an engine only: the files it is asked to analyze
formats = ["pe", "elf"]      # none named: every file
archs   = ["x86_64"]         # none named: every architecture

[view]                       # a view only: its tab of Analysis
title   = "Entropy"          # the tab's label, 16 characters at most; the name without it
follows = ["selection"]      # drawn again when this moves: "selection", "evidence", both or neither

[[glossary]]                 # a view only: what a word, a letter or a mark it draws means
term = "H"
text = "Shannon entropy of the block, from 0 (one byte value) to 8 (random)."
```

Rules, all checked when the folder is listed:

- `name` is lower-case letters, digits, `-` and `_`, 32 at most, and equal to
  the folder's name. It is also the namespace of an engine plugin's evidence
  keys (`feature:plugin.<name>.<path>=<value>`, with each `-` of the name
  written `_`), so an engine's name cannot start with a digit.
- `[engine]` is for engines. `formats` are the names `buffer.info` answers
  with (`pe`, `elf`, `macho`, `macho-fat`, `pdf`, `zip`…) and `archs` are
  `x86`, `x86_64`, `arm` and `arm64`. A file that is not covered is never
  sent, and the Evidence panel says `plugin.<name>: unsupported (…)`. An
  engine that names architectures is not asked about a file whose
  architecture is not known.
- `[view]` and `[[glossary]]` are for views ("A view" below). A `title` that
  is the name of one of staticbench's own tabs (Hex, Strings…) or of another
  plugin's tab is not used: the tab is called by the plugin's name, and the
  plugin's row in Settings says so. A glossary has at most 64 entries; a
  `term` is at most 32 bytes and is matched as it is drawn, and its `text` is
  one line of at most 400 bytes.
- `entry` is a relative path that stays inside the folder: no absolute path,
  no `..`, and not a link to a file outside the folder. For `exec` it must be
  an executable file.
- An unknown key anywhere in the file is an error, so a misspelt key does not
  silently do nothing.
- `[[params]]` are a transform's parameters ("What each kind is asked" says
  how each type is written in a recipe and sent). A parameter with no
  `default` must be written in the recipe. A `bytes` parameter's default is
  written as text and is those bytes.
- `[ui] menu` names a transform in the bytes menu and the palette (the part
  after the last `/`). `[ui] shortcut` is read and checked and not bound to
  anything yet.

## The wire

JSON-RPC 2.0, **one message per line**:

- A message is one JSON object followed by a newline (`\n`). JSON never needs
  a raw newline inside it, so serialise without pretty-printing. Empty lines
  are skipped.
- No `Content-Length` headers and no batches (a JSON array is not a message).
- Messages go both ways on the same pair of streams: staticbench sends
  requests on the plugin's standard input and reads answers on its standard
  output, and the plugin may send requests of its own (the host methods) on
  standard output and read their answers on standard input. Use an `id` of
  your own for those; any string or number.
- **Standard output carries nothing but messages.** A line there that is not a
  JSON-RPC 2.0 object stops the plugin (see "What gets a plugin stopped").
  Print your own messages to standard error: staticbench keeps the last lines
  and shows the last one if the plugin dies.
- One message is at most 16 MiB with its newline, either way. The handshake
  gives the number.
- staticbench handles at most 16 of a plugin's requests at once; one more is
  answered with error `-32000`.

A request, its answer, and an error:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"api":"1"}}
{"jsonrpc":"2.0","id":1,"result":{"api":"1","name":"my-view","version":"0.1.0","kind":"view"}}
{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"no method frobnicate"}}
```

A plugin that answers a call with an `error` is fine: the caller gets the
message and the plugin goes on running. Answer unknown methods with `-32601`.

## The environment

The program is started with its plugin folder as the working directory, no
arguments, and a short environment: `PATH`, `HOME`, `TMPDIR`, `LANG` and
`LC_ALL` from yours, plus `STATICBENCH_PLUGIN` (the plugin's name) and
`STATICBENCH_PLUGIN_API` (`1`). Nothing else from your shell is passed on,
because tokens and keys live there.

## The handshake

The first message is always `initialize`, and it must be answered within 5
seconds.

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{
  "api": "1",
  "host":   {"name": "staticbench", "version": ""},
  "plugin": {"name": "my-view", "kind": "view"},
  "limits": {"timeout_ms": 5000, "memory_mb": 256,
             "max_message_bytes": 16777216, "max_read_bytes": 1048576,
             "max_data_bytes": 8388608}}}
```

The answer says who the plugin is:

```json
{"jsonrpc":"2.0","id":1,"result":{"api":"1","name":"my-view","version":"0.1.0","kind":"view"}}
```

`api`, `name` and `kind` must equal what the manifest says; if one does not,
or the answer is an error, the plugin is stopped and the message says which.
`version` is the plugin's to state.

To stop a plugin staticbench sends the request `shutdown`. Answer it (with
`{}`) and exit. If there is no answer within a second, or the process is
still there a second after its standard input is closed, it is killed. A
plugin should also exit when its standard input ends.

## Host methods: what a plugin may ask

A plugin never opens a sample's file. It asks staticbench for bytes, a piece
at a time, so it needs no access to the sample store.

| Method | For | Params | Result |
| --- | --- | --- | --- |
| `buffer.info` | view, engine | `{"buffer": id}` | `{"id", "size", "format", "arch"?, "parent"?}` |
| `buffer.read` | view, engine | `{"buffer": id, "offset": n, "length": n}` | `{"data": base64, "eof": bool}` |
| `evidence.list` | view | `{"buffer": id, "filter": "good == 0"}` | `{"evidence": [Evidence…]}` |
| `selection.get` | view | none | `{"selection": Span or null}` |
| `evidence.emit` | engine, during `engine.analyze` | `{"evidence": [Evidence…]}` | `{}` |
| `host.log` | all | `{"level": "info", "message": "…"}` | `{}` |

- A buffer `id` is the buffer's sha256, as the calls that hand a plugin its
  work give it. `format` is `pe`, `elf`, `macho`, `pdf`… or empty. An engine
  has one buffer, the one it is analyzing: any other ID is `-32002`, and
  between analyses `buffer.*` and `evidence.emit` answer `-32001`. A view
  may read every buffer that has a sample tab (the file it is drawing, and
  the others that are open), at any time; a buffer whose tab was closed is
  `-32002`.
- `buffer.read`: `length` is 1 to 1048576 (1 MiB) and `offset` is not
  negative. The result has fewer bytes than asked at the end of the buffer
  and none past it; `eof` is true when nothing is left after them. `data` is
  standard base64.
- `evidence.list`: `filter` is a filter profile's query (the language of the
  Evidence panel's `:filter`); empty keeps everything, and a query that does
  not parse is `-32602` with the reason. It answers with what the engines
  have found so far, 10000 evidence at most. The engines go on finding more
  after a file is opened: a view that lists evidence says
  `follows = ["evidence"]` and is drawn again as it arrives.
- `selection.get` answers with where the analyst is in the hex view of the
  sample tab in front: the cursor's byte, or the selected bytes.
- `Evidence` is staticbench's one evidence type:
  `{"key", "kind", "source", "value", "spans"?: [Span], "meta"?: {…}, "children"?: […]}`.
  `Span` is `{"buffer", "offset", "length", "label"?}`.
- `host.log` levels are `debug`, `info`, `warn` and `error`. A message is cut
  at 4096 bytes and its control characters are replaced by spaces.
- A transform has only `host.log`: it is given its bytes and returns bytes.

Errors a host method answers with:

| Code | Meaning |
| --- | --- |
| `-32601` | no host method has that name |
| `-32602` | the params are missing or wrong; the message says what |
| `-32001` | not available: the method is not for this kind of plugin, or the host has nothing behind it in this call |
| `-32002` | no buffer has that ID |
| `-32000` | too many requests at once |
| `-32603` | staticbench failed to do it |

Nothing stands behind `buffer.*`, `evidence.*` and `selection.get` during a
check, so they answer `-32001`; `host.log` works.

## What each kind is asked

Every kind is asked `initialize` and `shutdown`. A **view** is asked
`view.render` and `view.event`, an **engine** is asked `engine.analyze` and
a **transform** is asked `transform.apply`.

### A view: `view.render` and `view.event`

A view plugin called `my-view` that is switched on is a tab of Analysis, in
every sample tab, after Hex, Strings, Structures and Functions. Its label is
`[view] title`. The tab is there as soon as the plugin is on; the program is
started when the tab is first shown.

The plugin does not draw on the screen and is never sent a key. It answers
with **rows of text**, and staticbench draws them, scrolls them and keeps
the cursor. So a view that takes a second to answer is a view whose rows are
a second old, and nothing else: the keys and the mouse do not wait for it.

To get the rows staticbench sends:

```json
{"jsonrpc":"2.0","id":7,"method":"view.render","params":{
  "buffer": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "size": 187392, "format": "pe", "arch": "x86_64", "bits": 64,
  "width": 92, "height": 40, "focused": true,
  "selection": {"offset": 4096, "length": 16}}}
```

and the answer is the grid:

```json
{"jsonrpc":"2.0","id":7,"result":{
  "rows": [
    [{"text": "OFFSET", "role": "title"}, {"text": "    H", "role": "title"}],
    [{"text": "0x00001000", "role": "button"}, {"text": "  7.91", "role": "entropy-high"}, {"text": "  packed?", "role": "dim"}]],
  "regions": [
    {"row": 1, "col": 0, "width": 10, "action": {"type": "jump", "offset": 4096, "length": 4096}},
    {"row": 1, "col": 18, "width": 7, "id": "why:4096"}]}}
```

- `buffer`, `size`, `format`, `arch` and `bits` are the file the tab is of,
  as `engine.analyze` gives them. Read it with `buffer.read`.
- `width` and `height` are the columns and the lines of the screen your rows
  have. A row that is wider is cut. **A grid may have more rows than
  `height`**: the tab scrolls over them, so draw the whole list (5000 rows
  at most) and not a page of it. Every row scrolls, a row of headings too:
  no row stays at the top.
- Over your rows staticbench draws one line of its own, `plugin my-view
  0.1.0  [draw again]  12 rows`, and the failures. It is not part of the
  grid, and row 0 is the first row of yours.
- `selection` is the analyst's place in the hex view of this file (the
  cursor's byte, or the selected bytes); it is left out when there is none.
- **A row** is a list of cells, each a `text` in a `role`. The cells of a
  row are drawn one after the other with nothing between them, so the
  blanks between two columns are part of a cell's text (`"  7.91"`). One
  character is one column of the screen: keep to characters that are one
  column wide (box drawing and block characters are; CJK and emoji are
  not), or what follows them is not where the regions say. A role is a name
  of the theme, never a colour, so the view is right in every theme:

  | Roles | For |
  | --- | --- |
  | `text` (the one a cell without a role has), `dim`, `title` | plain text, what matters less, a heading |
  | `button`, `tag` | something to click, a filled label |
  | `yara`, `capa`, `feature`, `string`, `region`, `flag`, `mark` | evidence of that kind, as the hex view highlights it |
  | `rare`, `uncommon`, `common`, `unique` | how common something is in the corpora |
  | `mal`, `good` | counts of malware files and goodware files |
  | `ok`, `warning`, `error`, `changed` | a verdict; bytes that differ |
  | `code`, `data`, `packed`, `payload`, `entropy-low`, `entropy-high` | what a stretch of the file holds |
  | `keyword`, `literal`, `number`, `variable`, `comment` | source text |

- **A region** makes `width` columns of a row, from column `col` (0 is the
  row's first character), do something when the analyst clicks them, or
  presses Enter with the cursor on them (`j`/`k` move between rows, `h`/`l`
  between the regions of a row). `col` and `width` count the characters of
  the row as it is drawn, not its cells: in the answer above, `col` 18 is
  after the 10 characters of the first cell, the 6 of the second and the
  two blanks of the third. A region may cover a part of a cell or several
  cells. It has an `action` or an `id`, not both:
  - with an **`action`**, staticbench does it at once and the plugin is not
    asked;
  - with an **`id`**, the plugin is asked, in `view.event` (below).
- **The actions:**

  | `type` | With | What staticbench does |
  | --- | --- | --- |
  | `jump` | `offset`, `length`? | shows those bytes in the Hex view (Back returns to your tab) |
  | `jump` | `key` | selects that evidence and shows its first match |
  | `select` | `offset`, `length`? | selects the bytes in the Hex view and stays in your tab |
  | `select` | `key` | selects that evidence: the Inspector shows it |
  | `open-buffer` | `buffer` | opens the buffer with that sha256 in a tab: one that is open, one derived from this file, or a corpus sample |

  `offset` and `length` (1 when left out) are bytes of the buffer the view
  is of; `key` is an evidence key (`yara:prod/Mine`, `feature:pe.imphash=…`).
- Everything is checked before any of it is drawn, and one thing that fails
  refuses the whole grid: a role that is not in the table, more than 5000
  rows, 64 cells or 512 characters in a row, more than 20000 regions, a
  region outside the grid or with neither an action nor an id, an action
  that names bytes outside the buffer. The sentence is drawn over the rows
  the view had before, and says what was wrong: `plugin my-view: its grid
  cannot be used: row 3, cell 1: there is no role "blue"…`. Control
  characters in a cell's text are drawn as blanks, and a bidi control
  (U+202E…) or a character that draws nothing (U+200B…) as a `·`, one
  column each, so the regions stay where you put them.

When the analyst activates a region that has an `id`, staticbench sends the
same params with the event:

```json
{"jsonrpc":"2.0","id":8,"method":"view.event","params":{
  "buffer": "9f86…0a08", "size": 187392, "format": "pe", "width": 92, "height": 40, "focused": true,
  "event": {"type": "activate", "region": "why:4096", "row": 1, "col": 18}}}
```

and the answer says what to do, if anything:

```json
{"jsonrpc":"2.0","id":8,"result":{"action": {"type": "select", "offset": 4096, "length": 4096}}}
```

- `action` is one of the actions above, checked the same way, or left out.
- After the answer the view is asked `view.render` again, since an event is
  how a view changes (a fold, another sort, more rows). Answer
  `{"same": true}` when nothing changed and the rows can stay.
- `"activate"` is the only event. Keys are not sent: they are staticbench's
  and the analyst's (`[keys]`).

When the rows are asked for:

- when the tab is first shown for a file, and when the panel's size changes;
- when what the view `follows` moves: `"selection"` (the analyst moved in
  the hex view) or `"evidence"` (an engine brought more);
- after a `view.event`;
- when the analyst asks: `[draw again]` in the line over the rows, or `g H`.

One thing at a time: staticbench sends the next `view.render` or
`view.event` only after the answer to the one before, so a plugin that reads
its input in a plain loop is correct. Each call has `timeout_ms`.

- There is one program for every sample tab: keep what a view remembers (a
  fold, a sort) by `buffer`.
- To say there is nothing to draw, answer with no rows. To fail, answer
  with an `error`: your message is drawn over the rows the view had, and
  you go on running.
- If the plugin is stopped ("What gets a plugin stopped"), the sentence is
  drawn over the rows the view had, and it is not asked again until the
  analyst asks (`[draw again]`, `g H`), which starts it again.

#### What the view's words mean

staticbench explains everything it draws: the mouse resting on a word shows
what it means, and `F1` lists every term of the view. A plugin's view is no
different, and the words are yours to explain, in `plugin.toml`:

```toml
[[glossary]]
term = "H"
text = "Shannon entropy of the block, from 0 (one byte value) to 8 (random)."
```

A `term` is looked for in the row as it is drawn, where the mouse is, in your
tab only. It may be a mark (`▶`), a word or several words (`file H`), and it
need not be a cell of its own: a word in the middle of a cell's text is
found. It is matched whole, so the term `H` is not found inside `HASH`, and
of two terms that fit the longer one is used. Write one for every heading,
mark and button. A word you wrote no term for is looked up in staticbench's
own glossary, which knows what an offset or a hash is. `about` is what `F1`
says the tab is for.

The whole of a view in Python, inside the loop of "A plugin in another
language" (`call` is under "An engine", below):

```python
    elif method == "view.render":
        p = msg["params"]
        head = base64.b64decode(call("buffer.read", {"buffer": p["buffer"], "offset": 0, "length": 16})["data"])
        rows = [[{"text": "OFFSET", "role": "title"}, {"text": "  BYTES", "role": "title"}],
                [{"text": "0x0000", "role": "button"}, {"text": "  " + head.hex(), "role": "string"}]]
        regions = [{"row": 1, "col": 0, "width": 6, "action": {"type": "jump", "offset": 0, "length": len(head)}}]
        send({"jsonrpc": "2.0", "id": mid, "result": {"rows": rows, "regions": regions}})
```

### An engine: `engine.analyze`

An engine plugin called `my-eng` that is switched on is one more engine, in
a slot of its own called `plugin.my-eng`, beside YARA-X, the module features
and the strings. Each file that is opened and that its `[engine]` covers is
given to it, and so is each buffer a recipe makes and each carved file.
What it finds is listed under FEATURES in the Evidence panel, selecting a
row shows its spans in the hex view, and its keys have prevalence badges and
pivots once the corpora were analyzed with it ("Counts and pivots" below).

For each buffer staticbench sends one request:

```json
{"jsonrpc":"2.0","id":7,"method":"engine.analyze","params":{
  "buffer": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "size": 187392, "format": "pe", "arch": "x86_64", "bits": 64}}
```

While the request is open the plugin reads the buffer with `buffer.read`
(and `buffer.info`), sends what it finds with `evidence.emit`, as often as
it likes, and then answers:

```json
{"jsonrpc":"2.0","id":7,"result":{}}
```

- `buffer` is the buffer's ID and `size` its length in bytes. `format` is
  empty when staticbench does not know the format; `arch` and `bits` are
  left out when they are not known.
- **One buffer at a time.** staticbench sends the next `engine.analyze` only
  after the answer to the one before, so a plugin that reads its input in a
  plain loop is correct. Files opened meanwhile wait for their turn.
- The whole analysis has `timeout_ms` (5 seconds unless the manifest says
  otherwise, ten minutes at most). An engine that needs longer for a large
  file asks for it in `[limits]`.
- **Wait for the answer of each `evidence.emit` before you answer
  `engine.analyze`.** Evidence that arrives after the answer belongs to no
  analysis and is refused (`-32001`).
- To say the buffer is not one you read after all, answer
  `{"unsupported": "why"}`: the panel shows `plugin.my-eng: unsupported
  (why)`, which is not a failure. To fail, answer with an `error`: the panel
  shows your message, and you go on running.
- Results are kept per file, under `cache/`, by the file's sha256, the
  plugin's `version` and a hash of its program (`entry`) and its
  `plugin.toml`: a file that is opened again is not sent again, and a plugin
  that was built again analyzes every file again. If your output depends on
  other files of yours (rules, a model), change `version` when they change.
- Do not keep anything between analyses that a later answer depends on: the
  same bytes must give the same evidence, or the cache and the index say one
  thing and a fresh run another.
- If the analyst closes the file while it is being analyzed, the plugin is
  stopped (a call cannot be withdrawn) and started again for the next file.

#### What may be emitted

```json
{"jsonrpc":"2.0","id":"e1","method":"evidence.emit","params":{"evidence":[
  {"key": "feature:plugin.my_eng.config.c2=10.0.0.1:443",
   "value": "10.0.0.1:443",
   "spans": [{"offset": 79104, "length": 12, "label": "c2"}],
   "meta": {"cipher": "rc4"},
   "children": [{"value": "decoded with the key at 0x8f00", "spans": [{"offset": 36608, "length": 16}]}]},
  {"key": "feature:plugin.my_eng.packer=upx"}]}}
```

Every evidence is checked before any of the call is kept, and one that fails
refuses the whole call with `-32602` and a message that names it:

- **The key is yours.** It is a feature key, `feature:<path>=<value>`, whose
  path starts with `plugin.<name>.`, your plugin's name with each `-` written
  `_` (`my-eng` emits `feature:plugin.my_eng.…`). After that come one or more
  words of lower-case letters, digits and `_` joined by dots (a word does not
  start with a digit), then `=` and the value: at most 4096 bytes, with `%`,
  control characters and bytes that are not UTF-8 written `%XX` in upper-case
  hex. A key of another kind (`yara:`, `capa:`, `string:`, `region:`), a
  feature outside your namespace (`feature:pe.imphash=…`) and a key that does
  not parse are refused: a plugin cannot write over another engine's facts.
- **The key is the fact.** Two files with the same key share the evidence:
  that is what the badge counts and what a pivot lists. Put in the value what
  should be equal between files (a C2 address, a config hash, a packer's
  name), and not an offset or a counter. Normalise it yourself (case,
  whitespace): the key is used as it is sent. The same key emitted twice for
  one buffer is one evidence with the spans of both.
- **`value`** is what the row shows; left out, it is the key's value.
  `kind` and `source` may be left out: they are `feature` and
  `plugin.<name>`, and anything else is refused.
- **Spans lie in the buffer.** `offset` is 0 or more, `length` is 1 or more
  and `offset + length` is at most `size`. `buffer` may be left out; if it is
  there it is the buffer being analyzed. No spans means the evidence is about
  the whole file. `label` is a few words for the Inspector.
- **`meta`** is a flat object of strings (`{"cipher": "rc4"}`), shown in
  the Inspector. A value that is a number, a list or an object refuses the
  call: write `"3"`, not `3`.
- **`children`** are places or details of one evidence (`value`, `spans`,
  `meta`): they have no key and no children of their own.
- The most: 10000 evidence in one call, 200000 for one buffer, 4096 spans
  and 1024 children for one evidence, 32 `meta` entries. Control characters
  in `value`, `label` and `meta` are replaced by spaces.

A refused call does not stop the plugin. So that it is not missed, the panel
says it under FEATURES when the analysis ends: `plugin.my-eng: one of its
evidence.emit calls was refused: evidence 0 (feature:pe.imphash=…): the key
is outside this plugin's own…`.

#### Counts and pivots

The numbers beside a row (malware files, goodware files) and the
list `p` pivots to come from the corpus index. An engine plugin's evidence
is put there by one command, and only for a plugin that is switched on:

```sh
staticbench corpus analyze --engine plugin.my-eng
```

It runs the plugin over every corpus file it covers, one at a time, and can
be stopped and run again. The default `corpus analyze`, a watched folder and
"index now" never run a plugin, so until this command has run the rows have
no counts. After the plugin is built again, the command analyzes every file
again and drops the keys the plugin no longer reports. Only the plugin's own
pass changes its keys in the index.

`staticbench triage` and `staticbench evidence` run the engines that are
switched on, as the app does, so `staticbench evidence sample.bin --kind
feature --json` is a way to see what your engine emits without opening the
app.

The whole of it in Python, inside the loop of "A plugin in another
language", with a `call` that sends a host request and reads lines until its
answer comes:

```python
    elif method == "engine.analyze":
        p = msg["params"]
        head = base64.b64decode(call("buffer.read", {"buffer": p["buffer"], "offset": 0, "length": 4})["data"])
        if head:
            call("evidence.emit", {"evidence": [{
                "key": "feature:plugin.my_eng.magic=" + head.hex(),
                "spans": [{"offset": 0, "length": len(head), "label": "magic"}]}]})
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
```

```python
def call(method, params):
    send({"jsonrpc": "2.0", "id": "h1", "method": method, "params": params})
    for line in sys.stdin:                  # one analysis at a time: the next line that
        m = json.loads(line)                # is not a request is the answer
        if m.get("id") == "h1" and "method" not in m:
            if "error" in m:
                raise RuntimeError(m["error"]["message"])
            return m["result"]
```

### A transform: `transform.apply`

A transform plugin called `my-xf` that is switched on is the step
`plugin.my-xf` in a recipe, beside the built-in ones:

```text
slice(0x13600,0x400) | base64 | plugin.my-xf(key=@0x8f00+16, rounds=3) | zlib
```

So everything recipes do works with it: the editor (`g X`) previews it as it
is typed, a saved recipe can hold it, the buffer the recipe makes is scanned
like any other, and its lineage, the cart items in it and a rule written from it
name the step. A recipe with the step reads only while the plugin is on.

Each time the step runs, staticbench sends one request:

```json
{"jsonrpc":"2.0","id":7,"method":"transform.apply","params":{
  "data": "aGVsbG8=",
  "params": {"key": "c2VjcmV0", "rounds": 3}}}
```

and the answer is the output:

```json
{"jsonrpc":"2.0","id":7,"result":{"data": "..."}}
```

- `data` is the step's input, standard base64: the output of the step before
  it. It is at most 8 MiB (8388608 bytes, `limits.max_data_bytes` in the
  handshake), and so is the `data` you answer with; a larger input is refused
  before you are asked, with a message that says to slice it first.
- `params` has every parameter of your `[[params]]` that the analyst wrote
  or that has a `default`, by name:

  | `type` | In a recipe | In `params` |
  | --- | --- | --- |
  | `int` | `rounds=3`, `rounds=0x10` | a number |
  | `float` | `ratio=0.5` | a number |
  | `bool` | `strict=true` | `true` or `false` |
  | `string` | `label="text"` | a string (bytes that are not UTF-8 are refused) |
  | `bytes` | `key=0x6b6579`, `key="text"`, `key=@0x8f00+16` | base64 |

  `@offset+len` reads the bytes at that offset of the buffer the recipe
  starts from, which is how a key next to a blob is given. `min` and `max`
  are held before you are asked. Parameters can be written by position, in
  the order of `[[params]]`.
- To refuse the input, answer with an `error`: the step fails with your
  message, the recipe editor shows it under the step, and you go on running.
  Use `-32602` when a parameter is the problem and any other code otherwise.
- Do not keep anything between calls that a later answer depends on: a
  derived buffer is made again from its recipe when it is reopened, so the
  same input and parameters must give the same output.
- The program is started the first time a step needs it and then stays, for
  every later step, until it is switched off or staticbench closes. Several
  `transform.apply` requests can be open at once (the editor previews while
  another recipe runs). If it is stopped ("What gets a plugin stopped"), the
  step that was running fails with that sentence and the next step starts
  it again.
- A transform returns bytes and nothing else. Evidence comes from the engines
  that scan the buffer the recipe makes.
  A buffer of 64 bytes or fewer is shown and not scanned until the analyst
  asks (`g S`), so try a transform on more than that.

The whole of it in Python, inside the loop of "A plugin in another language":

```python
    elif method == "transform.apply":
        p = msg["params"]
        data = base64.b64decode(p["data"])
        key = p["params"]["key"]                    # an int parameter
        out = bytes(b ^ key for b in data)
        send({"jsonrpc": "2.0", "id": mid, "result": {"data": base64.b64encode(out).decode()}})
```

### A transform as a WebAssembly module

With `runtime = "wasm"`, `entry` is a WebAssembly module and there is no
JSON-RPC at all. The module is a **WASI (preview 1) command**, which is what
`GOOS=wasip1 GOARCH=wasm go build`, Rust's `wasm32-wasip1` target, TinyGo's
`-target=wasi` and the WASI SDK for C make:

- The step's input is **standard input**, read to its end.
- The output is what the module writes to **standard output**.
- **Argument 1** is the `params` object above, as one line of JSON
  (`{"key":"c2VjcmV0","rounds":3}`). Argument 0 is the plugin's name.
- Exit status 0 is success. Any other status refuses the input, and the last
  line written to **standard error** is the message the analyst sees.

Each step is a new instance of the module: nothing is kept from one run to
the next, and two steps can run at once. The instance is given nothing but
those streams and that argument. It has no file system (not even a current
directory), no sockets, no environment variables, a clock that does not tell
the time and a random source that is not random. The module may import
functions from `wasi_snapshot_preview1` only.

Its limits are the manifest's: linear memory cannot grow past `memory_mb`, a
run that takes longer than `timeout_ms` is stopped, and the output is at most
256 MiB. The 8 MiB limit of `transform.apply` does not apply: the bytes are
not sent in a message. The compiled module is kept under `cache/wasm`, so only
the first run after a build pays for compiling.

`staticbench plugin check <name>` reads and compiles the module and says
whether it is one that can be run. Compiling runs none of it, so the check
does not need the plugin to be on.

## What gets a plugin stopped

Each of these kills the plugin's process, and everything it started (the
program runs in a process group of its own), and leaves one sentence in the
status line and under the plugin's row in Settings. None of them can hang the
app: the plugin is spoken to from a background job, never from the screen.

| What the plugin did | The message |
| --- | --- |
| Did not answer `initialize` in 5s | `plugin X did not answer the handshake within 5s and was stopped` |
| Did not answer a call within `timeout_ms` | `plugin X did not answer <method> within 5s and was stopped` (for an engine, `engine.analyze`: the whole analysis of one file; for a view, one `view.render` or `view.event`) |
| Exited, or closed its standard output | `plugin X stopped while <method> was running: it ended with exit status 3; it last wrote: <its last line on standard error>` |
| Sent a message over 16 MiB | `plugin X sent a message over the limit of 16 MiB and was stopped` |
| Wrote a line that is not JSON-RPC | `plugin X wrote something that is not JSON-RPC on its standard output and was stopped (its own printing belongs on standard error): "the start of the line"` |
| Held more memory than `memory_mb` | `plugin X used 301 MB of memory, over its limit of 256 MB and was stopped` |
| Answered the handshake wrongly | `plugin X did not shake hands and was stopped: it speaks api "2" and this staticbench speaks api 1` |
| Could not be started | `plugin X could not be started: <why>` |

A stopped plugin stays stopped until it is next needed or checked; it is not
restarted in a loop. An engine that was stopped while it analyzed a file has
the sentence under FEATURES for that file, in the status line and under its
row in Settings, and is started again for the next file. A view that was
stopped has the sentence over its rows and is started again when the analyst
asks it to draw again.

A wasm transform has no process to stop. What goes wrong in one ends the step
it was running with a sentence and nothing else: `the plugin X did not finish
within 5s and was stopped`, `the plugin X stopped: <what its runtime said>
(its memory is capped at 256 MB)`, or the last line it wrote before exiting
with a status that is not 0. A module that cannot be read or is not a WASI
command is `plugin X could not be started: <why>`.

About the memory limit: it is the memory the plugin's own process holds (its
physical footprint on macOS, its resident set on Linux), measured ten times a
second. It catches a plugin that runs away; it is not a hard wall, and a
process can allocate past it between two measurements. On a system where a
process's memory cannot be measured the limit is not enforced, and `plugin
check` says so.

## Commands

```text
staticbench plugin list [--json]             every folder in plugins/, on or off, or what is wrong with it
staticbench plugin check <name|folder> [--run]   read a plugin; start it if it is on, or with --run; compile a module
staticbench plugin new <kind> [name] [--dir DIR] [--wasm]   write a Go plugin to start from
```

`plugin check` takes an installed plugin's name, or a folder anywhere by a
path with a `/` in it (`./my-view/`), which is how a plugin is checked before
it is installed. For a transform it prints the step as a recipe writes it
(`in a recipe  plugin.my-xf(key, rounds?)`; a `?` marks a parameter that can
be left out). For a view it prints its tab's title, what it follows and how
many of its words it explains. For an engine it prints how its keys start, which files it is
asked to analyze and the command that indexes its evidence. It exits 1 when
anything is wrong.

```text
staticbench corpus analyze --engine plugin.<name>   run an engine plugin that is on over the corpora and index its evidence
```

### Drafts from the LLM agent

```text
staticbench llm ask <file> --blob OFF:LEN --help-with plugin [--kind engine|view|transform] [--question TEXT]
staticbench plugin drafts                    the plugins the agent drafted, in plugins/_drafts
staticbench plugin install-draft <name>      move plugins/_drafts/<name> into plugins/, switched off
```

The agent (Claude Code, Codex or Antigravity, with every tool off) can draft a plugin
from this document and the scaffold `plugin new` writes; in the app, `q n`
(a parser), `q V` (a view) and `q X` (a transform) on the Agent page ask for
one. staticbench writes its files only under `plugins/_drafts/<name>/`,
which is skipped like every folder starting with `_`: a draft is never
listed, built, started or switched on. Its `plugin.toml` and Go files are
read back, and what is wrong is sent to the agent once. Read the draft, build
it yourself, then install it; it is installed off, and you switch it on in
Settings like any plugin.

## A plugin in another language

The whole of a plugin that shakes hands, in Python (`runtime = "exec"`,
`entry = "plugin.py"`, the file executable):

```python
#!/usr/bin/env python3
import base64, json, sys

def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()                      # one line per message, flushed

for line in sys.stdin:                      # ends when staticbench closes our input
    msg = json.loads(line)
    method, mid = msg.get("method"), msg.get("id")
    if method is None:
        continue                            # an answer to a host call of ours
    if method == "initialize":
        me = msg["params"]["plugin"]
        result = {"api": "1", "name": me["name"], "version": "0.1.0", "kind": me["kind"]}
        send({"jsonrpc": "2.0", "id": mid, "result": result})
    elif method == "shutdown":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
        break
    elif mid is not None:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no method " + method}})
    print("handled", method, file=sys.stderr)   # logging goes to standard error
```

## Not in api 1

- `buffer.add` (a plugin making a derived buffer itself): a transform returns
  its bytes and staticbench makes the buffer.
- Evidence from a transform: it returns bytes, and the engines find the
  evidence in the buffer.
- A key of its own for a transform (`[ui] shortcut` is not bound).
- Cancelling a call: a call that is given up on is not withdrawn; a
  transform finishes it and its answer is dropped, and an engine or a view
  is stopped.
- For a view: keys of its own, the mouse wheel and drags (staticbench
  scrolls the rows), a tip for one region (the glossary explains terms), a
  page of its own outside Analysis, rows pushed without being asked for,
  and a view as a WebAssembly module.
- An engine's evidence of another kind (a rule match, a string, a region),
  several analyses at once in one engine, and an engine as a WebAssembly
  module.
- The exporter kind, which comes with the triage report (M6). There is no
  LLM-provider kind: the analysis agent (M4) runs the analyst's own Claude
  Code, Codex or Antigravity.
