package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"staticbench/internal/termsafe"
)

// The clipboard. Every copy goes through clip: the
// terminal's own clipboard escape (OSC 52), which reaches the analyst's
// machine over ssh, and the system's clipboard tool when there is one
// here (pbcopy, wl-copy, xclip), because many terminals and tmux drop
// OSC 52 without a word and the copy then looks like it did nothing.

// clipErrMsg is a clipboard tool that failed: the status line says so.
type clipErrMsg struct{ err string }

// clip puts s on the clipboard, with every control but tab and newline
// written as an escape: a sample's string holding ESC [ 201 ~
// would end a shell's bracketed paste, and what follows it would run as
// typed when the analyst pastes it.
//
// A copy that holds a newline says so in the status line ("copied 3
// lines"), which every copy sets before it comes here: pasted into a
// shell, a newline runs what is before it.
func (a *App) clip(s string) tea.Cmd {
	s = termsafe.Text(s)
	if n := clipLines(s); n != "" && !strings.Contains(a.status, n) {
		if a.status == "" {
			a.status = "copied " + n
		} else {
			a.status += " · " + n
		}
	}
	return tea.Batch(tea.SetClipboard(s), nativeCopy(s))
}

// clipLines is how many lines s is, "3 lines", or "1 line and a
// newline" when its one line ends in one; "" for no newline at all.
func clipLines(s string) string {
	if !strings.Contains(s, "\n") {
		return ""
	}
	n := strings.Count(strings.TrimSuffix(s, "\n"), "\n") + 1
	if n == 1 {
		return "1 line and a newline"
	}
	return fmt.Sprintf("%d lines", n)
}

// nativeCopy is the system clipboard tool, run off the UI goroutine; nil
// when there is none. Tests swap it.
var nativeCopy = osCopy

func osCopy(s string) tea.Cmd {
	if testing.Testing() {
		return nil // a test never writes the analyst's clipboard
	}
	argv := clipTool()
	if argv == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // a fixed system tool, never a sample
		cmd.Stdin = strings.NewReader(s)
		if out, err := cmd.CombinedOutput(); err != nil {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = err.Error()
			}
			return clipErrMsg{err: argv[0] + ": " + msg}
		}
		return nil
	}
}

// clipTool is the command line of the system's clipboard tool, or nil.
func clipTool() []string {
	look := func(argv ...string) []string {
		if _, err := exec.LookPath(argv[0]); err == nil {
			return argv
		}
		return nil
	}
	switch runtime.GOOS {
	case "darwin":
		return look("pbcopy")
	case "linux", "freebsd", "openbsd", "netbsd":
		if os.Getenv("WAYLAND_DISPLAY") != "" {
			if t := look("wl-copy"); t != nil {
				return t
			}
		}
		if os.Getenv("DISPLAY") != "" {
			if t := look("xclip", "-selection", "clipboard"); t != nil {
				return t
			}
			return look("xsel", "--clipboard", "--input")
		}
	}
	return nil
}
