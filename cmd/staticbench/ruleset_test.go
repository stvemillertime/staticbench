package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"staticbench/internal/config"
	"staticbench/internal/rulesets"
)

func TestRulesetCompileCommand(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)

	out, _ := run(t, "ruleset", "compile")
	if !strings.Contains(out, "created the prod rule set repo") || !strings.Contains(out, "prod (prod): 0 rules") {
		t.Fatalf("first compile: %q", out)
	}
	prod := filepath.Join(home, "rulesets", "prod")
	if err := os.WriteFile(filepath.Join(prod, "a.yar"), []byte("import \"pe\"\nrule A { condition: is_pe }\nrule B { condition: false }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = run(t, "ruleset", "compile")
	if !strings.Contains(out, "2 rules, 0 private") || !strings.Contains(out, "compiled in") ||
		!strings.Contains(out, "+2 ~0 -0 =0") || !strings.Contains(out, `note: a.yar:1: import "pe" stripped`) {
		t.Fatalf("second compile: %q", out)
	}
	out, _ = run(t, "ruleset", "compile", "--json")
	var res rulesets.BuildResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if len(res.Rulesets) != 1 || !res.Rulesets[0].Cached || res.Rulesets[0].Sync.Unchanged != 2 || len(res.Rulesets[0].CompiledHash) != 64 {
		t.Fatalf("json %+v", res)
	}

	// A broken drafts set fails the command but prod is still synced.
	if err := os.MkdirAll(filepath.Join(home, "rulesets", "drafts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "rulesets", "drafts", "x.yar"), []byte("rule X { condition: nope }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := newRoot()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs([]string{"ruleset", "compile"})
	err := root.ExecuteContext(context.Background())
	if !errors.Is(err, rulesets.ErrCompileFailed) || !strings.Contains(buf.String(), "drafts: compile failed") ||
		!strings.Contains(buf.String(), "error: x.yar:1: unknown identifier `nope`") || !strings.Contains(buf.String(), "prod (prod): 2 rules") {
		t.Fatalf("broken drafts: %v\n%s", err, buf.String())
	}
	root = newRoot()
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs([]string{"ruleset", "compile", "--ruleset", "nope"})
	if err := root.ExecuteContext(context.Background()); err == nil {
		t.Fatal("--ruleset is still a flag: there is one rule set (feat/one-rule-set)")
	}
}
