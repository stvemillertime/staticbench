package abdiff

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	tea "charm.land/bubbletea/v2"
	"github.com/BurntSushi/toml"

	"staticbench/internal/fsutil"
	"staticbench/internal/ruletest"
	"staticbench/internal/tomlsafe"
)

// HistorySuffix names a rule's A/B history beside it: <rule>.history.toml.
// It is not a rule file, so rule sets never compile it.
const HistorySuffix = ".history.toml"

// maxHistory bounds a history file.
const maxHistory = 8 << 20

type historyFile struct {
	Rule      string     `toml:"rule"`
	Decisions []Decision `toml:"decision"`
}

// HistoryPath is rule's history file beside rulePath.
func HistoryPath(rulePath, rule string) string {
	return filepath.Join(filepath.Dir(rulePath), rule+HistorySuffix)
}

// LoadHistory reads a history file; a missing file is no decisions.
func LoadHistory(path string) ([]Decision, error) {
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if st.Size() > maxHistory {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), maxHistory)
	}
	b, err := os.ReadFile(path) //nolint:gosec // beside the analyst's rule
	if err != nil {
		return nil, err
	}
	var h historyFile
	md, err := tomlsafe.Decode(b, &h)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("%s: unknown key %s", filepath.Base(path), u[0])
	}
	return h.Decisions, nil
}

// SaveHistory appends the decisions the file does not hold yet, through a
// temp file and a rename, and returns how many it added.
func SaveHistory(path, rule string, ds []Decision) (int, error) {
	old, err := LoadHistory(path)
	if err != nil {
		return 0, err
	}
	h := historyFile{Rule: rule, Decisions: old}
	added := 0
	for _, d := range ds {
		dup := false
		for _, o := range old {
			dup = dup || same(o, d)
		}
		if !dup {
			h.Decisions = append(h.Decisions, d)
			added++
		}
	}
	if added == 0 {
		return 0, nil
	}
	var b bytes.Buffer
	b.WriteString("# A/B decisions for " + rule + " (staticbench rule wizard). Not a rule file.\n")
	if err := toml.NewEncoder(&b).Encode(h); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return 0, err
	}
	if err := fsutil.WriteAtomic(path, b.Bytes(), 0o600); err != nil {
		return 0, err
	}
	return added, nil
}

func same(a, b Decision) bool {
	if a.Date != b.Date || a.Kept != b.Kept || a.Summary != b.Summary || len(a.Dropped) != len(b.Dropped) {
		return false
	}
	for i := range a.Dropped {
		if a.Dropped[i] != b.Dropped[i] {
			return false
		}
	}
	return true
}

// Tester adds the A/B diff to a ruletest.Tester (the TUI's RuleTester).
type Tester struct {
	*ruletest.Tester
}

// NewTester wraps t.
func NewTester(t *ruletest.Tester) *Tester { return &Tester{Tester: t} }

// Diff runs req (see Run).
func (t *Tester) Diff(ctx context.Context, req Request, publish func(tea.Msg)) (*Report, error) {
	var env ruletest.Env
	if t.Tester != nil {
		env = t.Env
	}
	return Run(ctx, env, req, publish)
}
