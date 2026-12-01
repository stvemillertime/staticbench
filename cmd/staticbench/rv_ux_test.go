package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
)

// TestRVUX010ErrorsAreSentences: a command that fails says what went
// wrong in words and what to do, not a wrapped Go error. Today
// `open /nonexistent` prints "lstat /nonexistent: no such file or
// directory" and `corpus ingest nope` "index: not found: corpus "nope"".
func TestRVUX010ErrorsAreSentences(t *testing.T) {
	t.Setenv(config.EnvHome, t.TempDir())
	dir := t.TempDir()
	for _, args := range [][]string{
		{"open", filepath.Join(dir, "missing.exe")},
		{"triage", filepath.Join(dir, "missing.exe")},
		{"evidence", dir},
		{"corpus", "add", "x", filepath.Join(dir, "nope"), "--polarity", "mal"},
		{"corpus", "ingest", "nope"},
		{"rule", "test", "nope.yar"},
	} {
		root := newRoot()
		var out, errOut bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errOut)
		root.SetArgs(args)
		err := root.ExecuteContext(context.Background())
		if err == nil {
			t.Errorf("%v: no error", args)
			continue
		}
		msg := err.Error()
		for _, raw := range []string{"lstat ", "stat ", "open /", ": no such file or directory", "not found: ", "buffer: "} {
			if strings.Contains(msg, raw) {
				t.Errorf("%v: %q reads as Go's error (%q)", args, msg, raw)
				break
			}
		}
	}
}
