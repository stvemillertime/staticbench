# ADR 0003: views depend on types, not on the packages that store or compute them

- **Status:** accepted and built (Nov 21 2026; proposed Nov 19 2026). The leaves went further than listed: see "As built".

## Context

CLAUDE.md says views do no I/O. Directly, they don't: no view imports `os`, `os/exec`, `database/sql` or an engine. `TestViewsImports` holds that.

Through their imports, though, nearly every view reaches the whole storage stack (`TestRVARCH003ViewsDoNotReachStorage`):

- **20 of the 21 view packages** (all but `ruletext`) reach `index`, `database/sql` and SQLite. The chain is `views` → `profile` → `chaff` → `index`, and `profile` imports `chaff` only for its verdict values (`chaff.ExactHit`).
- **`library`** reaches the YARA-X cgo binding: `publish` → `analyze` → `engine/yarax`.
- **`wizard`** reaches it too: `abdiff` → `rulesets`, and `scan` → `rulesets`. `abdiff` (`Report`, `FileSet`, …) joins the type moves below.
- Four direct imports exist only for their types, each allowed by this decision:
  - `pivot` → `index` (`PivotRow`, `PivotResult`, `BuiltText`)
  - `wizard` → `scan` (`Phase`, `Target`, `StopGoodLimit`)
  - `wizard` → `ruletest` (`Report`, `RuleReport`, …)
  - `library` → `publish` (`Entry`, `State`, …)

As a result, a view's tests link SQLite and YARA-X, and the compiler doesn't stop a view from calling `index.Open` or `(*publish.Home).Promote`.

## Decision

1. **Leaf type packages.** Move the value types views read into leaf packages that import only the standard library and `evidence`:
   - the chaff verdict → `evidence`, or a `chaff/verdict` leaf, so `profile` stops importing `chaff`
   - pivot rows → `index/pivotrow`, or the pivot view's own row type that the App fills
   - scan phases and targets → `scan/plan`
   - test reports → `ruletest/report`, and A/B reports → `abdiff/report`
   - library entries and states → `publish/entry`

   The producing package aliases or returns those types, so callers outside the views don't change.
2. **`TestViewsImports` loses its exceptions** and `TestRVARCH003…` loses its skip. From then on, no view reaches `database/sql`, SQLite or the YARA-X binding through any chain of imports.

## Consequences

- View packages build and test without cgo (faster `go test ./internal/tui/views/...`).
- The `index`, `scan`, `ruletest` and `publish` APIs keep their names through type aliases. There is no change to keys or data, so this is not a migration.

## As built (Nov 21 2026)

The type moves named above were not enough, because the packages the views took values from reached storage through more chains than the four direct imports. What was moved, each a leaf aliased by its producer (type aliases, constant and function names), so no caller outside the views changed:

| Leaf | What | Why it had to move |
| --- | --- | --- |
| `chaff/verdict` | `Score`, `Verdict` | `profile`, `session`, `bus` and `finder` imported `chaff` (and so `index`) for them |
| `index/pivotrow` | `Row`, `Result`, `BuiltText` | the pivot view |
| `scan/plan` | `Target`, `Phase`, `PhaseStats`, `Stop`, `FileError`, `ScanTarget` | the wizard view; `index.ScanTarget` is an alias now |
| `ruletest/report` | the report, its metrics and goals, and `Spec` (`<rule>.test.toml` with its encoder and checks) | the wizard view. `Metrics.famMatched` was written and never read: removed |
| `abdiff/report` | the A/B report, its diffs and decisions, and the variant build (text only) | the wizard view, the Library's history column |
| `publish/entry` | the Library's rows: `Entry`, `Where`, `State`, `Status` | the Library view |
| `rulesets/rulesrc` | rule source read without YARA-X: sets and files on disk, the lexer, guards, metadata, bundles, `Diag`, `DraftCheck` | `internal/wizard` and the report types need rule text and guards, which lived beside the compiler. It keeps copies of the index's role and status names (`TestIndexConstants`); `rulesets.Load` adds the YARA-X cache key |
| `engine/yarax/modschema` | the module schema and the vendored `.proto` files | the cart (and so every view that draws one) reached the engine, and under `yrx_fork` its C library, for the schema alone |

And one split: `internal/wizard` compiles nothing and touches no home. `Home` (setup, save, copies) and `Lint` (YARA-X's compile, then `wizard.LintChecked`) are `internal/wizard/wizhome`.

`TestViewsImports` has no exceptions; `TestRVARCH003ViewsDoNotReachStorage` runs over every view and every leaf, against `database/sql`, SQLite, the YARA-X binding, `index`, `engine/yarax`, `rulesets`, `scan`, `ruletest`, `abdiff`, `publish`, `chaff`, `corpus`, `analyze` and `wizhome`, and finds no cgo file in them.
