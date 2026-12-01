# Example plugins

Three plugins, one of each kind, written from `docs/PLUGINS.md` alone. Each
folder is a Go module of its own with no dependencies: it imports nothing of
staticbench and speaks to it only over the wire the document describes. Copy
one and change it.

| Folder | Kind | What it adds |
| --- | --- | --- |
| `entropy-map` | view | A tab called **Entropy**: the file's blocks with their Shannon entropy as a number and a bar. An offset jumps to the block in Hex, the bar selects it, `[finer]` and `[coarser]` change the block size, and the block the hex cursor is in is marked. |
| `hidden-pe` | engine | Evidence for a Windows program a file carries as text: the DOS stub's message as Base64, as hex digits or reversed. `feature:plugin.hidden_pe.dos_stub=base64`, with a span for each place. |
| `xtea` | transform (WebAssembly) | The recipe step `plugin.xtea(key=…, rounds?, big_endian?)`: XTEA decryption in ECB mode. |

## Build and install

A plugin is a folder under `~/.staticbench/plugins/` (or
`$STATICBENCH_HOME/plugins/`) that holds `plugin.toml` and the program it
names. Build the program where the source is and copy the folder:

```sh
cd examples/plugins/entropy-map && go build && cd -
cd examples/plugins/hidden-pe   && go build && cd -
cd examples/plugins/xtea        && GOOS=wasip1 GOARCH=wasm go build -o xtea.wasm && cd -

mkdir -p ~/.staticbench/plugins
cp -R examples/plugins/entropy-map examples/plugins/hidden-pe examples/plugins/xtea ~/.staticbench/plugins/

staticbench plugin list
staticbench plugin check entropy-map --run   # starts it and shakes hands
staticbench plugin check hidden-pe --run
staticbench plugin check xtea                # compiles the module; runs none of it
```

Then in the app: Settings (`,`), PLUGINS, Enter on each row. Nothing of a
plugin runs until its row is switched on.

## Try them

- **entropy-map**: open a file and press `g Y`, or click the Entropy tab.
  `j`/`k` move over the rows, `h`/`l` over what can be done in a row, Enter
  does it. `F1` lists what every word of the tab means.
- **hidden-pe**: open a file; what it finds is under FEATURES in the Evidence
  panel. Without the app: `staticbench evidence <file> --kind feature`. For
  counts and pivots, once: `staticbench corpus analyze --engine
  plugin.hidden-pe`.
- **xtea**: select the encrypted bytes in Hex, press `g X` and type the rest
  of the recipe, for example
  `plugin.xtea(key=0x000102030405060708090a0b0c0d0e0f)`, or
  `key=@0x8f00+16` for a key that is in the file. The key is the 16 bytes
  as hex digits after `0x`, in the order they are in the file. While the
  step is being typed the editor lists `key`, `rounds?` and `big_endian?`
  with how each is written; one with a `?` can be left out
  (`plugin.xtea(key=0x…, rounds=64, big_endian=true)`). The bytes menu's
  "Transform: XTEA decrypt…" opens the editor with `plugin.xtea(key=`
  typed.

## What the gate does with them

`bench/gate_m5_test.go` (`make gate-m5`, and `TestGateM5Synthetic` in `make
check`) builds each of these in its own module, installs the three in a
home, switches them on and checks that the tab draws the file, that the
engine's evidence is among the records `staticbench triage --json` prints
and the app holds, and that the module decrypts what `x/crypto`'s XTEA
decrypts.
