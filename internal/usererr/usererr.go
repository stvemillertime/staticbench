// Package usererr turns the common causes of a failed command into a
// sentence that says what went wrong and what to do: a
// missing file or folder, a folder given for a file, a file that cannot
// be read, an unknown corpus, and what a new install runs into: git or
// yr not there, a home that cannot be written. The CLI's root and the TUI's status line
// both ask here; the Go error stays the cause, for errors.Is and for
// `--verbose`.
package usererr

import (
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"staticbench/internal/buffer"
	"staticbench/internal/index"
)

// Error is a sentence for the analyst with the Go error under it.
type Error struct {
	Msg   string
	Cause error
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.Cause }

// Hints are what the sentence can name: the corpora there are, for an
// unknown one, and the staticbench home, for a path in it that cannot be
// written.
type Hints struct {
	Corpora []string
	Home    string
}

// Hinter is an error that knows its own sentence: a package this one
// cannot import (the YARA-X binding) says what went wrong and what to do.
type Hinter interface {
	UserHint() string
}

// Wrap is err as a sentence when its cause is one of the common ones,
// and err itself otherwise (and nil for nil).
func Wrap(err error) error { return WrapWith(err, Hints{}) }

// WrapWith is Wrap, naming what h knows.
func WrapWith(err error, h Hints) error {
	if err == nil {
		return nil
	}
	var u *Error
	if errors.As(err, &u) {
		return err
	}
	if s, ok := sentence(err, h); ok {
		return &Error{Msg: s, Cause: err}
	}
	return err
}

// Text is Wrap(err).Error(): the sentence, or the error as it is.
func Text(err error) string {
	if err == nil {
		return ""
	}
	return Wrap(err).Error()
}

var corpusName = regexp.MustCompile(`corpus "([^"]*)"`)

// Sentence says err's cause in words, with the next step, when it is
// one it knows.
func Sentence(err error) (string, bool) { return sentence(err, Hints{}) }

func sentence(err error, h Hints) (string, bool) {
	var pe *fs.PathError
	path := ""
	if errors.As(err, &pe) {
		path = pe.Path
	}
	var hi Hinter
	var xe *exec.Error
	if errors.As(err, &xe) && !errors.Is(xe.Err, exec.ErrNotFound) {
		xe = nil
	}
	switch {
	case errors.As(err, &hi):
		return hi.UserHint(), true
	case xe != nil && filepath.Base(xe.Name) == "git":
		return "git is not installed (or not on PATH): staticbench keeps your rules in a git repository. Install it (on macOS: xcode-select --install) and run this again; staticbench doctor checks the rest", true
	case xe != nil && filepath.Base(xe.Name) == "yr":
		return "yr, YARA-X's command line, is not on PATH, and this build of staticbench reads YARA-X's module outputs through it: build with make bootstrap and make install, which needs no yr (staticbench doctor says which build this is)", true
	case errors.Is(err, fs.ErrPermission) && path != "" && (inside(h.Home, path) || pe.Op == "mkdir"):
		where := "the folder " + path + " cannot be made or written"
		if inside(h.Home, path) {
			where = "staticbench cannot read or write in its home (" + path + ")"
		}
		return where + ": you have no permission there. Make the folder yours (chmod u+rwx, or chown), or set STATICBENCH_HOME to a folder you own", true
	case errors.Is(err, buffer.ErrNotRegular):
		return fmt.Sprintf("%s is not a file (a folder, a pipe or a device): name one file in it, or open the picker (staticbench with no file, then o) to look through a folder", orThat(path)), true
	case errors.Is(err, fs.ErrNotExist) && path != "":
		return fmt.Sprintf("there is no file or folder at %s: check the path (a relative path starts in the current folder)", path), true
	case errors.Is(err, fs.ErrPermission) && path != "":
		return fmt.Sprintf("%s cannot be read: you have no permission to read it (ls -l shows who can)", path), true
	case errors.Is(err, index.ErrNotFound):
		if m := corpusName.FindStringSubmatch(err.Error()); m != nil {
			known := "there are none yet"
			if len(h.Corpora) > 0 {
				known = "the corpora are " + strings.Join(h.Corpora, ", ")
			}
			return fmt.Sprintf("there is no corpus named %q (%s): staticbench corpus add <name> <folder> makes one", m[1], known), true
		}
	}
	return "", false
}

// inside reports whether path is home or under it ("" is no home).
func inside(home, path string) bool {
	if home == "" {
		return false
	}
	rel, err := filepath.Rel(home, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func orThat(path string) string {
	if path == "" {
		return "that"
	}
	return path
}
