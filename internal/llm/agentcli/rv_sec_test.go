package agentcli

import (
	"slices"
	"strings"
	"testing"
)

// TestRVSEC011EnvKept: the agent CLI gets
// the analyst's whole environment but PWD and two Claude Code markers.
// Its tools are off, so nothing in the run reads it today; it should get
// what a CLI needs to run and log in, and not the shell's other secrets.
func TestRVSEC011EnvKept(t *testing.T) {
	env := keptEnv([]string{"HOME=/h", "PATH=/bin", "ANTHROPIC_API_KEY=k", "AWS_SECRET_ACCESS_KEY=s", "GITHUB_TOKEN=g", "STATICBENCH_HOME=/x"}, "/w")
	for _, kv := range env {
		for _, k := range []string{"AWS_SECRET_ACCESS_KEY=", "GITHUB_TOKEN=", "STATICBENCH_HOME="} {
			if strings.HasPrefix(kv, k) {
				t.Errorf("the agent is given %s", kv)
			}
		}
	}
	for _, want := range []string{"HOME=/h", "PATH=/bin", "ANTHROPIC_API_KEY=k", "PWD=/w"} {
		if !slices.Contains(env, want) {
			t.Errorf("the agent is not given %s: %q", want, env)
		}
	}
}
