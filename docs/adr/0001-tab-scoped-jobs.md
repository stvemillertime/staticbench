# ADR 0001: every job a sample tab starts runs under the tab's context

- **Status:** accepted (Nov 20 2026); step 5 built Nov 20 2026. Proposed Nov 19 2026.

## Context

A sample tab owns an engine `Group` (`engine.Scheduler.NewGroup`), and `cmdTabClose` cancels it. That covers the engine slots only. The TUI starts other work for a tab in two ways, and neither is tied to the tab:

- **Bus jobs:** `bus.Go(name, fn)` gives `fn` the bus's context, which is the session's. 18 jobs start this way, and 10 of them discard the context (`func(_ context.Context, …)`): structure, funcmap, regions, detectors, descent, xrefs, carve, derived, hood-cart and agent (`TestRVCONC003TabJobsUseTheirContext`).
- **Commands:** `tea.Cmd` closures built with `a.jobCtx()`, which is also the session's.

After a close, those jobs run to the end. Their results are then dropped, because `tabOf` and `runOf` no longer find the tab. For the agent this costs money: the turn is sent, the answer is thrown away, and its cost is never added to the session's meter (`TestRVCONC002TabCloseStopsAgent`). The mapping can't be freed early either, since a job may still read it (`cmdTabClose`'s comment). So a closed tab's file stays mapped until the session ends.

## Decision

1. **A tab context.** `sampleTab` gets `ctx` and `cancel`, made when the tab opens, with the session's context as the parent. The engine `Group` takes its context from it.
2. **Bus jobs take a context.** `bus.Go` becomes `bus.Go(ctx, name, fn)`, and `fn` gets `ctx`. There is no variant that ignores it. A job for a tab passes `t.ctx`. App-wide jobs (Settings, Library, publish) pass the session's context.
3. **Commands take one too.** `a.jobCtx()` becomes `a.jobCtx(t)` where the work is a tab's.
4. **Closing a tab cancels everything of the tab's.** `cmdTabClose` calls `t.cancel()`, and that one call replaces today's piecemeal cancels (group, finder, diff, plugin view). The agent's run context is derived from `t.ctx`.
5. **Each tab counts its jobs** (a `sync.WaitGroup`). When the count reaches zero after a close, the tab's mapping is unmapped. It no longer waits for the session to end.
6. **Jobs must honour the context.** The long ones (descent, xrefs, detectors, carve) check `ctx.Err()` between units of work: a function, a region, a section.

## Consequences

- `TestRVCONC002…` and `TestRVCONC003…` lose their skips.
- A tab-close leak test is added next to `TestSessionCloseLeaks` (`archtest.Leaks`). It opens two tabs, closes one with jobs in flight, and checks that their goroutines end.
- R3 measures the memory a closed tab gives back, which is the address space it unmaps.
- The bus's API changes, which touches every `bus.Go` call (18 in the TUI). The change is mechanical, and the compiler finds every site.

## As built (Nov 20 2026)

1. **A tab context.** `sampleTab.tabCtx` and `tabCancel`, made in `newTab` under the session's context. Tabs made before `OpenSample` knows that context are tied to it there (`context.AfterFunc`). The engine `Group` keeps its own context and its own `Cancel`, which `cmdTabClose` still calls: the scheduler takes none from outside.
2. **Bus jobs take a context.** `bus.Go(ctx, name, fn)`, and `bus.Digests` and `bus.ScoreStrings` take one too. The job's context is `ctx`, also ended by the bus's `Close`, and it ends when the job returns. So a job that starts another passes the context it was given, not its own (the structure → regions, carve, funcmap → xrefs → detectors chain). `TestRVCONC003TabJobsUseTheirContext` checks that no TUI job discards its context or runs under the background's.
3. **Commands take one too.** No `a.jobCtx(t)`: a tab's work takes `ctxOf(t)` (the finder, the diff, the rule test and A/B diff, the code scan, the commonality scan, a view plugin's calls, the agent's turn). `a.jobCtx()` stays for the App's own work: publish, the Library's test of every rule, Settings, and adding an opened file to the index (it reads the path, not the mapping, and its write should finish).
4. **Closing a tab cancels everything of the tab's.** `cmdTabClose` calls `tabCancel`. The finder, diff and plugin-view cancels stay, because they also reset their state. The close also lets go of the probes' hold for the tab's rule test, code scan and publish, which nothing released before (their done messages find no tab). A turn's answer that lands after its tab closed still adds its cost to the session's meter.
5. **Each tab counts its jobs.** `bus.Track` puts a `bus.Tracker` in the tab's context, and every job `Go` starts under it is counted until it returns. **The unmap is not built here.** A derived buffer aliases its parent's mapping (a leading `slice`, a carved object), can be open in another tab or held by the cart after the parent's tab closes, and `evidence.Buffer.Close` is not safe against a concurrent reader. Unmapping needs reference counts on mappings first. It goes with the work that measures live memory (step 5, below).
6. **Jobs honour the context.** `triage.ScanXrefs` and `triage.Detect` take a context and stop between steps and fat slices; the carver stops between objects; descent, the neighborhood constants and the derived-list load check it before they publish. A job whose context ended publishes nothing.

Tests: `TestRVCONC002TabCloseStopsAgent`, `TestRVCONC003TabJobsUseTheirContext`, `bus.TestGoTakesItsContext`, and `TestTabCloseLeaks` (goleak): two tabs, an agent turn being answered in one, the tab closes; the turn's context ends, the tab's jobs return, and nothing of the tab is left running while the session goes on.

## Step 5 as built (Nov 20 2026)

5. **Each tab's tracker is a gate, and the last one out unmaps.** `bus.Tracker` counts what `Enter`s it: every job `bus.Go` starts under the tab's context, and every command that reads the tab's buffer (`tabCmd`: the finder, the diff, a view plugin's render and event, the recipe preview, carving's password and expand, a derived buffer's recipe, the XOR brute force and scan). `Close` lets nothing more enter and waits for what had. A closed tab is retired by a job (`App.retire`): its engine group is waited for, its gate closed, then its buffer handle; a tab of 64 MiB or 100,000 strings or more is followed by `debug.FreeOSMemory`. Work still running after 10 s keeps the mapping until the session ends.

   The two things the unmap needed first:
   - **A derived buffer that aliases its parent's mapping holds it.** An `evidence.Buffer` is a handle; `Buffer.Alias` makes another on the same mapping (`derive.Slice`, and `derive.Make` when its output lies in the parent: `Buffer.Holds`). The mapping is unmapped when its last handle closes, so a parent's tab can close while its slice is open elsewhere. A handle dropped without a `Close` (a carved child not opened, an agent's recipe) lets go when it is collected (`runtime.AddCleanup`).
   - **`Buffer.Close` is safe against a reader.** It no longer sets `Data` to nil (a write that raced every reader), it lets go of its handle once from any goroutine, and the unmap comes only after the gate has drained.

   At exit `Session.unmap` cancels each tab's context and closes its gate (at most 10 s) after the engines and plugin views stop, then closes the buffers; a tab whose work did not end keeps its mapping for the process to drop.

Tests: `TestRVPERF008ClosedTabUnmaps` (a slice's tab keeps its parent's bytes after the parent's tab closes; closing both unmaps), `TestRVPERF009ExitWaitsForCommands` (a command reading at exit finishes, one not started never runs), `evidence.TestBufferAlias`.
