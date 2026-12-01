// Package guard turns a panic into an error where staticbench works on a
// sample's bytes. A parser or adapter bug on hostile input
// is a panic, and a panic on a goroutine nobody recovers ends the process:
// a batch run loses every sample after it, and the TUI's command
// goroutines are Bubble Tea's, whose recover shuts the app down. Call
// runs a function under a recover; Cmd does the same for a tea.Cmd and
// every command it hands back in a batch or a sequence.
package guard

import (
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"

	tea "charm.land/bubbletea/v2"
)

// PanicError is a recovered panic: what panicked, the value and where.
type PanicError struct {
	Name  string // what was running: "engine yara", "analyze", "carve"
	Value any    // the value passed to panic
	Site  string // file:line of the frame that raised it
	Stack string // the goroutine's stack at the recover
}

func (e *PanicError) Error() string {
	return fmt.Sprintf("%s panicked: %v (%s)", e.Name, e.Value, e.Site)
}

// Recover is deferred to turn a panic into *errp. It must be called
// directly by the defer statement:
//
//	defer guard.Recover("analyze", &err)
func Recover(name string, errp *error) {
	if r := recover(); r != nil {
		*errp = newPanic(name, r)
	}
}

// Call runs fn, turning a panic into a *PanicError. A memory fault on a
// mapped sample (a file truncated under its mmap) panics there too
// instead of killing the process (debug.SetPanicOnFault, on this
// goroutine while fn runs).
func Call(name string, fn func() error) (err error) {
	prev := debug.SetPanicOnFault(true)
	defer debug.SetPanicOnFault(prev)
	defer Recover(name, &err)
	return fn()
}

// PanicMsg is a TUI command's recovered panic. The App shows it on the
// status line; the rest of the app goes on.
type PanicMsg struct {
	Err *PanicError
}

// Cmd is cmd run under a recover: a panic becomes a PanicMsg. A command
// that hands back a tea.Batch or tea.Sequence has each of those commands
// wrapped too, so nothing it starts escapes the net. nil stays nil.
func Cmd(name string, cmd tea.Cmd) tea.Cmd {
	if cmd == nil {
		return nil
	}
	return func() (msg tea.Msg) {
		prev := debug.SetPanicOnFault(true)
		defer debug.SetPanicOnFault(prev)
		defer func() {
			if r := recover(); r != nil {
				msg = PanicMsg{Err: newPanic(name, r)}
			}
		}()
		return wrapMsg(name, cmd())
	}
}

// seqType is Bubble Tea's unexported sequence message type, taken from a
// sequence of two commands (one would be returned as itself).
var seqType = reflect.TypeOf(tea.Sequence(func() tea.Msg { return nil }, func() tea.Msg { return nil })())

func wrapMsg(name string, msg tea.Msg) tea.Msg {
	switch m := msg.(type) {
	case tea.BatchMsg:
		out := make(tea.BatchMsg, len(m))
		for i, c := range m {
			out[i] = Cmd(name, c)
		}
		return out
	case nil:
		return nil
	}
	if reflect.TypeOf(msg) == seqType {
		cmds := reflect.ValueOf(msg).Convert(reflect.TypeOf([]tea.Cmd(nil))).Interface().([]tea.Cmd)
		out := make([]tea.Cmd, len(cmds))
		for i, c := range cmds {
			out[i] = Cmd(name, c)
		}
		return reflect.ValueOf(out).Convert(seqType).Interface()
	}
	return msg
}

func newPanic(name string, r any) *PanicError {
	return &PanicError{Name: name, Value: r, Site: site(), Stack: string(debug.Stack())}
}

// site is the file:line of the first frame outside the runtime and this
// package under the recovering defer: where the panic was raised.
func site() string {
	pc := make([]uintptr, 64)
	frames := runtime.CallersFrames(pc[:runtime.Callers(3, pc)])
	for {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, "runtime.") && !strings.HasSuffix(f.File, "/internal/guard/guard.go") && f.File != "" {
			return fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)
		}
		if !more {
			return "unknown site"
		}
	}
}
