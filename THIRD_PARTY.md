# Third-party code and credits

staticbench is licensed under the Apache License 2.0 ([LICENSE](LICENSE)).
This file lists what it includes, what it is derived from and what it
depends on. [NOTICE](NOTICE) carries the notices that go with a copy.

## Code in this repository that came from elsewhere

| Where | From | Licence | What was done to it |
| --- | --- | --- | --- |
| `third_party/bubbletea/` | [Bubble Tea](https://github.com/charmbracelet/bubbletea) v2.1.1, Charmbracelet, Inc. | MIT (`third_party/bubbletea/LICENSE`) | One patch in `tea.go`, described in `PATCH.md` |
| `third_party/arm64asm/` | `arm64/arm64asm` of [golang.org/x/arch](https://pkg.go.dev/golang.org/x/arch) v0.33.0, The Go Authors | BSD-3-Clause (`third_party/arm64asm/LICENSE`) | One patch in `decode.go`, described in `PATCH.md` |
| `third_party/yara-x/0001-capi-module-outputs.patch` | A change to [YARA-X](https://github.com/VirusTotal/yara-x) 1.25.0's C API and Go binding | BSD-3-Clause, as YARA-X | Written for staticbench; applied by `make bootstrap` |
| `internal/engine/yarax/modschema/protos/` | YARA-X 1.25.0's module definitions (`.proto` files) | BSD-3-Clause (`LICENSE` beside them) | Unchanged |
| `internal/parsers/pe/yarax.go`, `ordnames_gen.go` and the parts of `internal/parsers/pe/` that say so; `internal/parsers/dotnet/yarax.go`; parts of `internal/parsers/lnk/` | YARA-X 1.25.0's PE, .NET and LNK module parsers (Rust) | BSD-3-Clause | Rewritten in Go so that a value staticbench shows is the value YARA-X reports. The ordinal-to-name tables are generated from YARA-X's. |
| `internal/parsers/lnk/names_gen.go` | [winapi](https://github.com/retep998/winapi-rs) 0.3.9 (`propkey.rs`, `knownfolders.rs`, `shlobj.rs`), which transcribes the Windows SDK headers | MIT or Apache-2.0 | Property-key and known-folder names, generated into a Go table |
| `internal/mutate/` | Cerebro string mutations: [stairwell-inc/threat-research](https://github.com/stairwell-inc/threat-research/tree/main/cerebro-string-mutations), by way of its successor Cerebro-NG | MIT, Copyright (c) 2022 Stairwell, Inc. (text below) | The mutation catalogue rewritten in Go as YARA-X patterns; the stack-string forms reworked against real builds |

## Credits

Ideas and methods that staticbench uses, with thanks:

- **"Hunting with weak signals"**, Stairwell: the method behind string
  mutations. <https://stairwell.com/news/hunting-with-weak-signals/>
- **frenchstack**, @notareverser: stack strings as hex patterns over
  `mov` immediates.
  <https://gist.github.com/notareverser/4f6b9c644d4fe517889b3fbb0b4271ca>
- **bobstack**, @bitsofbinary: the `mov [esp+x]` stack-string forms.
  <https://bitsofbinary.github.io/yara/2023/04/05/100daysofyara-day-95.html>
- **Hex and decimal encodings**, @greglesnewich.
- **Joachim Metz's libfwsi and liblnk format notes**: the layout of shell
  items and LNK extra-data blocks where Microsoft's specification is
  silent. Only the documentation was used; no code.
- **[MS-SHLLINK], [MS-CFB], the PE/COFF specification, ECMA-335**: the
  formats themselves.

## Tools staticbench runs but does not include

- **[YARA-X](https://github.com/VirusTotal/yara-x)** (BSD-3-Clause).
  `make bootstrap` downloads its source, applies the patch above and builds
  its C library, which is linked into the binary. The library brings its
  own Rust dependencies; their licences are in YARA-X's repository.
- **[FLOSS](https://github.com/mandiant/flare-floss)** (Apache-2.0).
  Optional. Run as a separate program if you installed it.
- **[capa](https://github.com/mandiant/capa)** (Apache-2.0). Planned;
  it will be run as a separate program.
- **Claude Code**. Optional and yours: the agent runs the copy you
  installed, under your own agreement with its provider.

## Go modules linked into the binary

From `go version -m staticbench`. Each module's licence text is in its
source, which `go mod download` fetches.

| Module | Licence |
| --- | --- |
| charm.land/bubbletea/v2 (the copy in `third_party/`) | MIT |
| charm.land/lipgloss/v2 | MIT |
| github.com/BurntSushi/toml | MIT |
| github.com/FastFilter/xorfilter | Apache-2.0 |
| github.com/VirusTotal/yara-x/go | BSD-3-Clause |
| github.com/bufbuild/protocompile | Apache-2.0 |
| github.com/charmbracelet/colorprofile | MIT |
| github.com/charmbracelet/ultraviolet | MIT |
| github.com/charmbracelet/x/ansi, x/term, x/termios, x/windows | MIT |
| github.com/clipperhouse/displaywidth | MIT |
| github.com/clipperhouse/uax29/v2 | MIT |
| github.com/glaslos/tlsh | Apache-2.0 |
| github.com/klauspost/compress | BSD-3-Clause, with parts under MIT and Apache-2.0 |
| github.com/lucasb-eyer/go-colorful | MIT |
| github.com/mattn/go-runewidth | MIT |
| github.com/mattn/go-sqlite3 | MIT; it includes SQLite, which is in the public domain |
| github.com/muesli/cancelreader | MIT |
| github.com/rivo/uniseg | MIT |
| github.com/spf13/cobra | Apache-2.0 |
| github.com/spf13/pflag | BSD-3-Clause |
| github.com/tetratelabs/wazero | Apache-2.0 |
| github.com/ulikunitz/xz | BSD-3-Clause |
| github.com/xo/terminfo | MIT |
| golang.org/x/arch, x/crypto, x/sync, x/sys, x/text | BSD-3-Clause |
| google.golang.org/protobuf | BSD-3-Clause |

Used by the tests only: go.uber.org/goleak (MIT).

## Licence texts not found elsewhere in this repository

### Cerebro string mutations

```
MIT License

Copyright (c) 2022 Stairwell, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### winapi

Used under the Apache License, Version 2.0, whose text is in
[LICENSE](LICENSE). Copyright (c) 2015-2018 The winapi-rs Developers.
