// Command staticbench is a TUI for static malware triage and YARA-X rule writing.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"staticbench/internal/analyze"
	"staticbench/internal/corpus"
	"staticbench/internal/termsafe"
	"staticbench/internal/usererr"
	"staticbench/internal/worker"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	root := newRoot()
	out, errOut := terminalSafe(os.Stdout), terminalSafe(os.Stderr)
	root.SetOut(out)
	root.SetErr(errOut)
	if w := rootWarning(os.Geteuid(), os.Args[1:]); w != "" {
		fmt.Fprintln(errOut, w)
	}
	err := root.ExecuteContext(ctx)
	stop()
	flush(out, errOut)
	if errors.Is(err, errDoctor) {
		os.Exit(1) // its lines said it
	}
	if err != nil {
		fmt.Fprintln(errOut, "staticbench:", err)
		var u *usererr.Error
		if verbose && errors.As(err, &u) {
			fmt.Fprintln(errOut, "  (from:", u.Cause.Error()+")")
		}
		flush(errOut)
		if errors.Is(err, corpus.ErrInterrupted) || errors.Is(err, analyze.ErrInterrupted) {
			os.Exit(130)
		}
		if errors.Is(err, errTestFailed) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

// terminalSafe is w for the CLI's text: a sample's names
// and strings are written with every control as an escape
// (termsafe.Writer), so an export name holding OSC 52 or U+009B cannot
// act on a terminal. A pipe or a file gets the same text, since what
// reads it (less -R, a tee to the terminal, a log viewer) is a terminal
// too, unless --raw asks for the bytes as they are. The TUI writes to the
// terminal itself, not through these.
func terminalSafe(w io.Writer) io.Writer { return &cliWriter{safe: termsafe.Writer{W: w}, raw: w} }

// cliWriter is termsafe.Writer, or w as it is under --raw. The flag is
// read on each write: it is parsed after main makes the writers and
// before a command writes.
type cliWriter struct {
	safe termsafe.Writer
	raw  io.Writer
}

func (c *cliWriter) Write(p []byte) (int, error) {
	if rawOutput {
		return c.raw.Write(p)
	}
	return c.safe.Write(p)
}

// rootWarning is the line main prints once when staticbench runs as
// root (euid 0): a sample that got out of a parser would have the whole
// machine. The scan worker, a child of the one that warned, says
// nothing.
func rootWarning(euid int, args []string) string {
	if euid != 0 || len(args) > 0 && args[0] == worker.SubCommand {
		return ""
	}
	return "staticbench: warning: running as root. staticbench reads hostile files; a flaw in a parser would then give a sample the whole machine. Run it as your own user."
}

func flush(ws ...io.Writer) {
	for _, w := range ws {
		if c, ok := w.(*cliWriter); ok {
			_ = c.safe.Flush()
		}
	}
}
