# Terminals on macOS

staticbench runs in any terminal that draws 256 colours and reports the
mouse. Nothing it does needs a setting changed: every action has a key
that every terminal sends, a menu entry and a palette entry. The settings
below make it nicer, not possible.

Run `staticbench doctor` in the terminal you will use. Its `colour` and
`keyboard` lines say what that terminal answered.

## What staticbench asks of a terminal

| | With it | Without it |
| --- | --- | --- |
| 24-bit colour | The themes as they were drawn | The nearest of 256 colours |
| Mouse reporting (SGR) | Clicks, drags, the wheel, right-click menus | Keys and the palette only |
| The kitty keyboard protocol | `ctrl+i` is Forward | `ctrl+i` is Tab, as it always was; `] ]` is Forward |
| Option as Alt | `alt+1`…`alt+9`, `alt+left`, `alt+right`, `alt+w`, `alt+c` | The other key of each (below) |

### The alt keys and their other keys

On a Mac, Option types a letter of its own (Option-W is `∑`) unless the
terminal is told that Option is Alt. No action has an alt key alone
(`TestAltKeysAreNeverAlone`):

| Alt key | The key every terminal sends | What |
| --- | --- | --- |
| `alt+1` … `alt+9` | `g 1` … `g 9` | Go to sample tab |
| `alt+left` | `ctrl+o`, `[ [` | Back |
| `alt+right` | `] ]` (`ctrl+i` with the kitty protocol) | Forward |
| `alt+w` | `\ w` | Strings: wrap long strings |
| `alt+c` | `ctrl+t` | Copy the selection while typing a rule or a prompt |

## Each terminal

What to set comes from each terminal's own documentation, read on Nov 30
2026. "Not found" means its documentation does not say.

| Terminal | Option as Alt | Kitty keyboard protocol | Mouse reporting | 24-bit colour |
| --- | --- | --- | --- | --- |
| **Terminal.app** | Settings → Profiles → *profile* → Keyboard → **Use Option as Meta key**. Off by default. Option-Left and Option-Right move by a word and are not `alt+left` and `alt+right` either way: use `[ [` and `] ]`. | No | View → **Allow Mouse Reporting** (⌘R). On for each new window. | Since macOS 26 |
| **iTerm2** | Settings → Profiles → Keys → General → **Left Option Key** and **Right Option Key**: choose **Esc+**. | Yes, when Profiles → Keys → General → **Apps can change how keys are reported** is on. | Settings → Profiles → Terminal → **Enable mouse reporting**. Holding Option while clicking turns it off for that click. | Yes |
| **Ghostty** | `macos-option-as-alt`. Unset, it is `true` on the U.S. Standard and U.S. International layouts and `false` on every other: set `macos-option-as-alt = true` (or `left`) there. | Yes | On | Yes |
| **kitty** | `macos_option_as_alt`, `no` by default: set `left`, `right` or `both`, and restart kitty (a reload does not apply it). The kitty protocol does not change this: Option-W is still text. | Yes | On | Yes |
| **WezTerm** | Left Option is Alt and right Option types letters by default (`send_composed_key_when_left_alt_is_pressed = false`, `…right… = true`). | Only with `config.enable_kitty_keyboard = true`. It is `false` by default, and then `ctrl+i` is Tab. | On | Yes |

## What was checked, and how

**In a pseudo-terminal, with the real binary** (`tools/keylat`, Nov 30
2026, macOS 27.2.1). keylat sends the bytes a terminal sends and reads the
screen. It does not answer the kitty protocol's question, so it stands for
Terminal.app and for WezTerm as installed:

- `] ]` and `[ [` walk the jump history; so do `ESC [1;3C` and `ESC [1;3D`
  (`alt+right`, `alt+left`) and `ctrl+o`.
- Tab is the next match, never Forward.
- `ESC f`, which Terminal.app is reported to send for Option-Right, does
  nothing.
- `\ w` and `ESC w` (`alt+w`) switch wrapping; `∑` (Option-W with Option
  not Alt) does nothing.
- A key to the end of its frame in Hex, 160×48: p50 3.5 ms, p95 4.8 ms,
  the slowest of 300 10.8 ms (the budget is 16 ms).

**Not done, and not planned: the walk by hand in each terminal's own
window.** It needs somebody at the keyboard, and a filled-in row is a
welcome contribution. Until a row below is filled in, that
terminal's line in the table above is its documentation's word, not
something seen. Ten minutes a terminal:

1. `staticbench doctor`: note the `colour` and `keyboard` lines.
2. `go run ./cmd/sbgen pe /tmp/walk.exe`, then `staticbench open /tmp/walk.exe`.
3. Mouse: click a toolbar page button, drag a panel border, turn the
   wheel in Hex, right-click a row.
4. Keys every terminal sends: `g o` to an offset, `ctrl+o`, `] ]`, `[ [`;
   on Strings (`2`), `\ w` twice.
5. With Option as Alt set as above: `alt+w` on Strings, `alt+left`,
   `alt+right`, `alt+1`.
6. `ctrl+i` after a jump back: Forward where doctor's `keyboard` line was
   a tick, the next match elsewhere.
7. Look at the theme: borders joined, no stray letters after a resize.

| Terminal and version | doctor: colour | doctor: keyboard | Mouse | Keys (4) | Alt keys (5) | `ctrl+i` | Drawing | By, date |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Terminal.app | | | | | | | | |
| iTerm2 | | | | | | | | |
| Ghostty | | | | | | | | |
| kitty | | | | | | | | |
| WezTerm | | | | | | | | |
