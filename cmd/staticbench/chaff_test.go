package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"staticbench/internal/chaff"
	"staticbench/internal/config"
	"staticbench/testdata/gen"
)

func runErr(args ...string) error {
	root := newRoot()
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs(args)
	return root.ExecuteContext(context.Background())
}

// TestChaffBuildCommand runs corpus add, ingest and chaff build end to end
// over the synthetic corpus, in a temporary home.
func TestChaffBuildCommand(t *testing.T) {
	home := t.TempDir()
	t.Setenv(config.EnvHome, home)
	m, err := gen.Corpus(filepath.Join(t.TempDir(), "c"), 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := runErr("chaff", "build"); err == nil || !strings.Contains(err.Error(), "no goodware") {
		t.Errorf("build before ingest: %v", err)
	}
	run(t, "corpus", "add", "malware", "--polarity", "mal", filepath.Join(m.Dir, "mal"))
	run(t, "corpus", "add", "goodware", "--polarity", "good", filepath.Join(m.Dir, "good"))
	run(t, "corpus", "ingest", "malware")
	run(t, "corpus", "ingest", "goodware")

	out, errOut := run(t, "chaff", "build", "--corpus", "goodware", "--n", "6", "--min-df", "2", "--budget", "900MB")
	for _, want := range []string{"chaff build 0001-", "(current)", "strings.sst", "df >= 2, with counts", "rare.fuse", "df < 2, filter only", "ngram6.fuse", "min-df 2", "of 900.0 MB", "os: macos-15, ubuntu-24.04, win11"} {
		if !strings.Contains(out, want) {
			t.Errorf("build output lacks %q:\n%s", want, out)
		}
	}
	for _, want := range []string{"goodware files", "exact tier by goodware document frequency", "keys df>=T"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr lacks %q: %q", want, errOut)
		}
	}
	paths := config.PathsFor(home)
	first, err := chaff.Current(paths.Chaff)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := chaff.ReadManifest(filepath.Join(paths.Chaff, first))
	if err != nil {
		t.Fatal(err)
	}

	// A tight budget raises min-df; --json prints the manifest.
	budget := m1.Exact.Size + m1.Rare.Size + 64<<10 + m1.Ngram.Size/3
	out, _ = run(t, "chaff", "build", "--budget", strconv.FormatInt(budget, 10), "--ngram-floor", "0", "--exclude-os", "macos-15", "--json")
	var m2 chaff.Manifest
	if err := json.Unmarshal([]byte(out), &m2); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.HasPrefix(m2.BuildID, "0002-") || m2.Ngram.MinDF <= m1.Ngram.MinDF || m2.Ngram.MinDFRequested != 2 ||
		m2.Total > budget || len(m2.Ngram.ExcludeOS) != 1 || m2.Ngram.Files >= m1.Ngram.Files {
		t.Errorf("tight build %+v (first %+v)", m2, m1)
	}
	if cur, _ := chaff.Current(paths.Chaff); cur != m2.BuildID {
		t.Errorf("current %q, want %q", cur, m2.BuildID)
	}
	f, err := chaff.OpenCurrent(paths.Chaff)
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != m2.BuildID || f.Ngram().MinDF() != m2.Ngram.MinDF {
		t.Errorf("opened %s min-df %d", f.ID, f.Ngram().MinDF())
	}
	_ = f.Close()

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"chaff", "build", "--corpus", "malware"}, "not goodware"},
		{[]string{"chaff", "build", "--corpus", "nope"}, "nope"},
		{[]string{"chaff", "build", "--budget", "1kB"}, "budget"},
		{[]string{"chaff", "build", "--budget", "lots"}, "bad size"},
		{[]string{"chaff", "build", "--exclude-os", "beos"}, "beos"},
		{[]string{"chaff", "build", "--n", "40"}, "window length"},
		{[]string{"chaff", "build", "--exact-min-df", "0"}, "at least 1"},
		{[]string{"chaff", "build", "--budget", "200MB"}, "n-gram floor"},
		{[]string{"chaff", "build", "--ngram-floor", "lots"}, "bad size"},
	} {
		if err := runErr(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err = %v, want %q", c.args, err, c.want)
		}
	}
	// Over budget, the split projection is still printed: it is what the
	// next build's settings are chosen from.
	root := newRoot()
	var eb bytes.Buffer
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&eb)
	root.SetArgs([]string{"chaff", "build", "--budget", strconv.FormatInt(64<<10+128, 10), "--ngram-floor", "0"})
	if err := root.ExecuteContext(context.Background()); !errors.Is(err, chaff.ErrBudget) || !strings.Contains(err.Error(), "rare.fuse alone") || !strings.Contains(eb.String(), "keys df<T") {
		t.Errorf("over budget: %v, stderr %q", err, eb.String())
	}
	// A higher T is honoured and reported.
	out, _ = run(t, "chaff", "build", "--exact-min-df", "3")
	if !strings.Contains(out, "df >= 3, with counts") || !strings.Contains(out, "df < 3, filter only") {
		t.Errorf("--exact-min-df 3 output:\n%s", out)
	}
	if len(m2.Exact.Splits) == 0 || m2.Exact.Splits[0].MinDF != 1 || m2.Exact.Splits[0].Common != m2.Exact.Keys+m2.Rare.Keys {
		t.Errorf("manifest splits %+v", m2.Exact.Splits)
	}
	if ids, _ := chaff.Builds(paths.Chaff); len(ids) != 3 {
		t.Errorf("builds after failed runs: %v", ids)
	}
}
