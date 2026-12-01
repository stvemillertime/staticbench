# Bubble Tea v2.1.1, patched for staticbench

This is `charm.land/bubbletea/v2` v2.1.1 (MIT, `LICENSE`), its non-test Go
files unchanged but for one patch in `tea.go`, used through a `replace` in
staticbench's `go.mod`.

Upstream writes a frame only on its renderer's ticker (at most 120 fps), so
a key's frame waited 0–8.3 ms for the next tick after `View`, and the
keystroke budget (16 ms to the screen) could not be held with margin. The
patch: `Program.render` asks the renderer goroutine (`renderNow`) to write
the frame at once, which it does when the last write was at least a frame's
time ago; otherwise the ticker writes it. The frame rate stays at most
`WithFPS`.

To move to a new upstream version: copy its non-test `.go` files, `go.mod`,
`go.sum` and `LICENSE` here, and apply the `staticbench patch` hunks
in `tea.go` again (`grep -n "staticbench patch" tea.go`).
