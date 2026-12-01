# ADR 0004: one helper writes files in place, and the UI's settings are written off the UI goroutine

- **Status:** accepted and built (Nov 21 2026; proposed Nov 19 2026). See "As built".

## Context

**Each package writes files its own way.** 16 packages write a file and rename it into place, each with its own code (`TestRVARCH002OneAtomicWrite`):

- **10 don't sync the file before the rename:**
  - `config/ui.go` (ui.toml)
  - `tui/layout/file.go` (saved layouts; gone: there is one layout and no layout files)
  - `tui/llmsettings.go` (the agent's prompts)
  - `recent`
  - `abdiff/history.go`
  - `llm/llmstore` (saved threads, paid-for answers)
  - `ruletest/spec.go` (the rule's tests)
  - `derive/store.go`
  - `rulesets/compile.go` (the compiled cache)
  - `engine/cache.go` (the result cache)

  After a power loss or a kernel panic, APFS can leave such a file empty or partial under its final name.
- **5 use a fixed temporary name (`path + ".tmp"`):** `config/ui.go`, `tui/layout/file.go`, `tui/llmsettings.go`, `recent` and `chaff`. Two writers at once (the TUI and a CLI command) write the same temporary file.
- **The packages that sync do it differently.** Some sync the file and some also sync the directory.

**ui.toml is written on the UI goroutine.** `App.saveUI` calls `config.WriteUI` directly, from 23 call sites: setting toggles, the end of a layout drag, the drawer's height, plugin switches. That is file I/O in an `Update`, against CLAUDE.md's "Nothing on the UI goroutine does I/O" and the 16 ms keystroke budget. This is the only direct I/O on the UI goroutine the review found. An AST survey of `internal/tui` covered `os`, `io/fs`, `filepath.Walk*` and the injected stores, outside function literals.

## Decision

1. **One helper.** `internal/fsutil.WriteAtomic(path, data, perm)`:
   - creates the temporary file with `os.CreateTemp` in the target's directory, under a unique name
   - writes it, syncs it (on darwin Go's `File.Sync` is `F_FULLFSYNC`) and closes it
   - renames it into place, then syncs the directory
   - removes the temporary file on any error

   Every package above uses it. The result cache and the compiled-rule cache may ask for no sync (`WriteAtomic(…, NoSync)`), because both can be rebuilt. R2 decides that with the cache's new format.
2. **One writer for ui.toml.** The App sends each new `config.UI` (with a version number) to a single writer goroutine. The writer keeps the latest version and writes it; versions in between are skipped. `saveUI` stays the one call site and returns at once. A write error comes back as a message, and the status line says it.
3. **The merge with the file on disk stays.** It moves into the writer: a plugin switched off on disk stays off. The writer reads ui.toml just before it writes.
4. **Test hooks.** The writer's file operations go through a small interface, so tests can count writes and fail them.

## Consequences

- `TestRVARCH001…` and `TestRVARCH002…` lose their skips. `TestRVARCH002…`'s allowlist is `internal/fsutil` alone.
- A sync on every ui.toml write is acceptable once it is off the UI goroutine. The writer coalesces, so a drag writes once at its end.
- R2 measures what the sync costs on the result cache's write path, then decides whether to keep it.

## As built (Nov 21 2026)

- **`internal/fsutil`**: `WriteAtomic`/`WriteAtomicFunc` (a whole file), `Create`…`Commit`/`Abort` (a file written as it is made: the chaff filter's tables, the result cache's packs), `Install` (a file already written under a temporary name: the corpus store's clone), `Move` (a file or folder already written: a plugin draft installed, a chaff build put in place), and `CreateIn`/`WriteAtomicIn`/`MoveIn` over an `os.Root` (a rule-set folder). Temporary names start `.tmp-` (`fsutil.IsTemp`, which the cache's and the compiled-rule cache's sweeps skip) and are unique. Every writer of the Context's list uses it, and so do the ones the list did not name: the chaff filter's three, the corpus store, cases, saved profiles and recipes, the publish status file, the default prelude, `staticbench triage --out`. `source_dir` (the directory memo) is rows of `index.db`, with no file of its own.
- **Options:** `NoSync` for the stores that are rebuilt: the result cache's packs (R2's decision: rename, no sync, the per-sample lock) and the compiled-rule cache. `NoDirSync` for the corpus store: the blob is synced, its folder is not, since a folder sync per blob took the ingest benchmark from 602 samples/s to 208 (the budget is 20). A power loss can lose a blob's rename, never leave a partial blob, and a missing blob is a corpus-health count (card C-13). The mode is set after the sync in `Install` (a sync of an inode just changed cost another 30 %).
- **ui.toml's writer** (`internal/tui/uiwriter.go`): one per file path in the process; its goroutine runs only while there is something to write (so the leak checks see none at rest). `saveUI` hands in a deep copy (`config.UI.Clone`) and queues a command that waits for the write that covers it; the answer, `uiSavedMsg`, switches off what the merge kept off and says a failure (`saveUIAs` names it: "the picks were not kept"). The file operations are the `uiFiles` interface (tests count and fail them). `App.FlushUI` at `Session.Run`'s and `Close`'s end. Tests read ui.toml after the writer is flushed (`readUI`).
- **Tests:** `TestRVARCH002OneAtomicWrite` over `internal` and `cmd`: no `os.Rename`, no `Rename` on an `os.Root`, no `path + ".tmp"` outside `internal/fsutil` and the test helpers. `TestRVARCH001NoUIWriteOnUIGoroutine`: `config.WriteUI` and `ReadUI` only inside a function literal or the writer's file operations. `internal/fsutil`'s own tests (two writers at once never mix, a failed write leaves the target, a link never takes a root's write out).
