package usererr

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/buffer"
	"staticbench/internal/index"
)

// hinted is an error that says its own sentence (Hinter).
type hinted string

func (h hinted) Error() string    { return "raw: " + string(h) }
func (h hinted) UserHint() string { return string(h) }

// TestSentences: each common cause becomes a sentence with a next step
// and no Go error text, and the cause is still under it for errors.Is.
func TestSentences(t *testing.T) {
	dir := t.TempDir()
	_, missing := os.Stat(filepath.Join(dir, "nope.exe"))
	for _, c := range []struct {
		err  error
		want string
		is   error
	}{
		{fmt.Errorf("corpus: %w", missing), "there is no file or folder at " + filepath.Join(dir, "nope.exe"), fs.ErrNotExist},
		{&fs.PathError{Op: "open", Path: dir, Err: buffer.ErrNotRegular}, dir + " is not a file", buffer.ErrNotRegular},
		{&fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}, "/x cannot be read", fs.ErrPermission},
		{fmt.Errorf(`%w: corpus "nope"`, index.ErrNotFound), `there is no corpus named "nope" (the corpora are mal, good)`, index.ErrNotFound},
	} {
		got := WrapWith(c.err, Hints{Corpora: []string{"mal", "good"}})
		if !strings.HasPrefix(got.Error(), c.want) || !errors.Is(got, c.is) {
			t.Errorf("%v: %q", c.err, got)
		}
		for _, raw := range []string{"stat ", "no such file", "not found: ", "buffer: "} {
			if strings.Contains(got.Error(), raw) {
				t.Errorf("%q still reads as Go's (%q)", got, raw)
			}
		}
	}
	// What a new install runs into: no git, no yr, a home it cannot
	// write, and an error that says its own sentence.
	home := filepath.Join(dir, "home")
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("rulesets: git init: %w: ", &exec.Error{Name: "git", Err: exec.ErrNotFound}), "git is not installed"},
		{fmt.Errorf("yarax: yr not found on PATH: %w", &exec.Error{Name: "yr", Err: exec.ErrNotFound}), "yr, YARA-X's command line, is not on PATH"},
		{fmt.Errorf("config: %w", &fs.PathError{Op: "mkdir", Path: filepath.Join(home, "store"), Err: fs.ErrPermission}), "staticbench cannot read or write in its home (" + filepath.Join(home, "store") + ")"},
		{&fs.PathError{Op: "open", Path: filepath.Join(home, "index.db"), Err: fs.ErrPermission}, "staticbench cannot read or write in its home"},
		{&fs.PathError{Op: "mkdir", Path: "/elsewhere/x", Err: fs.ErrPermission}, "the folder /elsewhere/x cannot be made or written"},
		{fmt.Errorf("engines: %w", hinted("the yr on PATH is the wrong version")), "the yr on PATH is the wrong version"},
	} {
		if got := WrapWith(c.err, Hints{Home: home}); !strings.HasPrefix(got.Error(), c.want) || !errors.Is(got, errors.Unwrap(got)) {
			t.Errorf("%v: %q", c.err, got)
		}
	}
	// Another program that is not there is not git's sentence, and a
	// file outside the home that cannot be read keeps its own.
	if got := Wrap(&exec.Error{Name: "floss", Err: exec.ErrNotFound}); strings.Contains(got.Error(), "git") {
		t.Errorf("floss missing: %q", got)
	}
	if got := WrapWith(&fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}, Hints{Home: home}); !strings.HasPrefix(got.Error(), "/x cannot be read") {
		t.Errorf("a file outside the home: %q", got)
	}
	if other := errors.New("something else"); Wrap(other) != other { //nolint:errorlint // the same error back, not one wrapping it
		t.Error("an unknown cause is changed")
	}
}
