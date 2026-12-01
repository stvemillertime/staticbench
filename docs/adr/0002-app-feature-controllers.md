# ADR 0002: split the App into a shell and feature controllers

- **Status:** accepted (Nov 21 2026; proposed Nov 19 2026). Steps 1, 3 and 4 are built; step 2 is begun with the finder. See "As built".

## Context

`internal/tui.App` is the program's single model. As measured on main at `d7afb49`:

| | |
| --- | --- |
| `App` fields | 114 (plus `sampleTab`'s 60, through the embedded active tab) |
| methods on `*App` | 851, in 70 files and 38,131 non-test lines |
| `App.update`'s type switch | 102 cases, one per message type of every feature |
| reconcilers after every message | 10 `want*` calls (families, pivot, neighbors, shared pivots, finder, diff, probes, wizard, plugin view, drawer), including on mouse motion |

The features are files of one package, not packages. Each reads and writes the App's fields freely. Counting the distinct `App` fields each feature file touches:

| File | App fields | Tab fields through `a.` |
| --- | --- | --- |
| `finder.go` | 17 | 4 |
| `wizard.go` | 17 | 4 |
| `pivot.go` | 16 | 6 |
| `ask.go` | 13 | 8 |
| `recipe.go`, `mutate.go`, `settings.go` | 12 each | |
| `publish.go`, `carve.go` | 11 each | |

Most of those shared fields are shell services, not feature state: `status` (written from 57 files), `queued` (21), `tk` (21), `bus` (17), `samples` (14), `focus`, `now`, `ctx`.

The sample-tab split is sound. Messages carry a buffer ID and find their tab whether it is active or not (`tabOf`, `tabWith`). Overlays tied to one sample (`recipeEd`, `xor`, `mutPick`) close when their sample goes. The cost is coupling. A feature can't be tested, read or changed without the whole App. Every new message type is one more case in `update`. Every new reconciler runs on every message.

## Decision

Move features out of `App` one at a time, starting with the ones most coupled to it (finder, wizard, pivot, ask, settings). For each one:

1. **A `shell` interface carries the services.** Status line, queue a command, focus, now, the session context and the bus, the theme tokens, `tabOf`. The App implements it. A feature gets the shell, not the App.
2. **The feature owns its state.** It is a controller struct (`finderCtl`, …) holding the fields only it uses. Today those sit loose on `App` (`extracts`, `chaffFilter`, `finderGood`, `finderGoodGen` for the finder) or on `sampleTab` (`fnd`).
3. **Messages are routed by owner.** Each feature's messages implement `featureMsg{ feature() featureID }`. `update` sends them to the owner's `handle(msg) tea.Cmd`, which replaces a case per message type. The keys, mouse and palette stay in the App's registry, which calls the controller's commands.
4. **Reconcilers are registered and gated.** A controller says which changes it reacts to (selection, generation, tab, open views). `Update` runs only the reconcilers whose inputs changed, not all ten on a mouse move.
5. **Where a package boundary pays, the controller moves to its own package** (`internal/tui/finderui`, …). Each is a separate step, taken when its tests can drive it through `shell` alone.

Cosmetic moves are not part of this: renaming, regrouping files, or splitting `app.go` without cutting a dependency.

## Consequences

- Each extraction is its own branch, with golden and parity tests unchanged (`TestCommandParity`, `TestTriageParity`, the goldens).
- `App` shrinks by the feature's fields and methods. `update` loses its cases.
- R3 measures how much the gated reconcilers save per keystroke and per mouse move.
- Risk: features that call each other today (wizard ↔ cart ↔ publish) need their calls to go through the shell or through messages. Those calls are found during each extraction, not up front.

## As built (Nov 21 2026)

1. **The shell** (`internal/tui/shell.go`): `setStatus`, `queue`, `clock`, `jobCtx`, `indexGen`, `tabOf`, `allTabs`, `active`, `centerShows`. The App implements it. The theme tokens and the bus are not in it yet: no controller needs them so far, and they join when one does.
2. **The finder's controller** (`finderCtl`, `finder_ctl.go`): it owns the goodware counts its scans confirmed this generation (`App.finderGood`, `finderGoodGen` before) and handles the finder's four messages (`finderMsg`, `finderScanMsg`, `finderScanDone`, `finderBatch`). What it still asks of the App is a named interface, `finderHost`: starting and stopping the goodware scan and the finder's status sentence. Moving those, the finder's run, its commands, its tab state (`sampleTab.fnd`) and `extracts`/`chaffFilter` into the controller is the finder's own branch, as the Consequences say (one extraction a branch). Then the wizard, pivot, ask and settings, in that order.
3. **Routing by owner**: a message with a `feature()` method goes to its owner's `handle` before `App.update`'s switch (`App.route`). The finder's four cases are gone from the switch.
4. **Reconcilers registered and gated**: the nine `want*` steps are the list `reconcilers`, run after an Update unless it was quiet. The one gate built is the one this ADR names: a mouse move with no button and no drag only moves the hover, and runs none. Per-reconciler inputs are left to the extractions: each controller declares what it reacts to when it moves, since today's reconcilers read App and tab fields that no one tracks. Measured with the fixture PE and no Finder or Diff page: a hover Update is 2.29 µs with or without the gate, because each reconciler stops at its first check; the gate pays with those pages open, whose reconcilers count the tab's keys.
5. Not yet: a controller in a package of its own.

Held by `internal/archtest`'s `TestADR0002FeaturesThroughTheShell` (no owned message is a case of `App.update`; no `*Ctl` holds an `*App`) and by `TestHoverRunsNoReconciler` and `TestFinderMessagesGoToTheirController` in `internal/tui`. The goldens, `TestCommandParity` and `TestTriageParity` are unchanged.
