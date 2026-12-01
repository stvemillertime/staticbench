// Package report is the rule test's report and spec as value types: a
// run's stages, each rule's metrics, goals and verdict, and the rule's
// <rule>.test.toml. It is a leaf (no index, SQLite or YARA-X), so the
// rule wizard's view draws a report without them (ADR 0003).
// ruletest aliases it and runs the tests.
package report

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"staticbench/internal/evidence"
	"staticbench/internal/fsutil"
	"staticbench/internal/tomlsafe"
)

// TestSuffix is the unit test file next to a rule: <rule>.test.toml.
const TestSuffix = ".test.toml"

// Ref is one reference binary of a unit test, by sha256 (the binaries stay
// in the sample store).
type Ref struct {
	SHA256        string           `toml:"sha256"`
	Note          string           `toml:"note,omitempty"`
	ExpectStrings []string         `toml:"expect_strings,omitempty"`
	ExpectOffsets map[string]int64 `toml:"expect_offsets,omitempty"`
}

// ID is the reference's sha256 as a buffer id.
func (r Ref) ID() (evidence.BufferID, error) {
	var id evidence.BufferID
	b, err := hex.DecodeString(strings.TrimSpace(r.SHA256))
	if err != nil || len(b) != len(id) {
		return id, fmt.Errorf("ruletest: %q is not a sha256", r.SHA256)
	}
	copy(id[:], b)
	return id, nil
}

// Spec is a rule's <rule>.test.toml: its goals and its unit test.
type Spec struct {
	// Goals such as "fp_files == 0", "tp_files >= 3" (see ParseGoal).
	Goals   []string `toml:"goals,omitempty"`
	Match   []Ref    `toml:"match,omitempty"`
	NoMatch []Ref    `toml:"no_match,omitempty"`
}

// Empty is true for a spec with nothing in it.
func (s Spec) Empty() bool {
	return len(s.Goals) == 0 && len(s.Match) == 0 && len(s.NoMatch) == 0
}

// Clone is a deep copy.
func (s Spec) Clone() Spec {
	c := Spec{Goals: slices.Clone(s.Goals)}
	cl := func(rs []Ref) []Ref {
		var out []Ref
		for _, r := range rs {
			r.ExpectStrings = slices.Clone(r.ExpectStrings)
			if r.ExpectOffsets != nil {
				m := make(map[string]int64, len(r.ExpectOffsets))
				for k, v := range r.ExpectOffsets {
					m[k] = v
				}
				r.ExpectOffsets = m
			}
			out = append(out, r)
		}
		return out
	}
	c.Match, c.NoMatch = cl(s.Match), cl(s.NoMatch)
	return c
}

// Has reports whether sha is a reference, and whether as a match.
func (s Spec) Has(sha evidence.BufferID) (found, match bool) {
	h := sha.String()
	for _, r := range s.Match {
		if strings.EqualFold(r.SHA256, h) {
			return true, true
		}
	}
	for _, r := range s.NoMatch {
		if strings.EqualFold(r.SHA256, h) {
			return true, false
		}
	}
	return false, false
}

// AddRef adds sha as a match or no_match reference, moving it if it is the
// other kind. It reports whether the spec changed.
func (s *Spec) AddRef(sha evidence.BufferID, match bool, note string) bool {
	found, was := s.Has(sha)
	if found && was == match {
		return false
	}
	s.RemoveRef(sha)
	r := Ref{SHA256: sha.String(), Note: note}
	if match {
		s.Match = append(s.Match, r)
	} else {
		s.NoMatch = append(s.NoMatch, r)
	}
	return true
}

// RemoveRef drops sha from both lists.
func (s *Spec) RemoveRef(sha evidence.BufferID) bool {
	h := sha.String()
	n := len(s.Match) + len(s.NoMatch)
	del := func(r Ref) bool { return strings.EqualFold(r.SHA256, h) }
	s.Match = slices.DeleteFunc(s.Match, del)
	s.NoMatch = slices.DeleteFunc(s.NoMatch, del)
	return len(s.Match)+len(s.NoMatch) != n
}

// Merge adds the references of o that s does not have (by sha256); goals
// stay s's. Saving the wizard's spec over a test file merges
// the file's references in, so a reference added by hand is kept.
func (s *Spec) Merge(o Spec) {
	for _, r := range o.Match {
		if id, err := r.ID(); err == nil {
			if found, _ := s.Has(id); !found {
				s.Match = append(s.Match, r)
			}
		}
	}
	for _, r := range o.NoMatch {
		if id, err := r.ID(); err == nil {
			if found, _ := s.Has(id); !found {
				s.NoMatch = append(s.NoMatch, r)
			}
		}
	}
}

// Parse reads a test file. Unknown keys, a bad sha256 or a goal that does
// not parse are errors.
func Parse(data []byte) (Spec, error) {
	var old oldSpec
	md, err := tomlsafe.Decode(data, &old)
	s := old.Spec
	s.Goals = dropGone(s.Goals)
	if err != nil {
		return Spec{}, fmt.Errorf("ruletest: %w", err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return Spec{}, fmt.Errorf("ruletest: unknown keys: %s", strings.Join(keys, ", "))
	}
	return s, s.Validate()
}

// Validate checks the sha256s, the goals and the expected strings.
func (s Spec) Validate() error {
	var errs []error
	for _, g := range s.Goals {
		if _, err := ParseGoal(g); err != nil {
			errs = append(errs, err)
		}
	}
	for _, list := range [][]Ref{s.Match, s.NoMatch} {
		for _, r := range list {
			if _, err := r.ID(); err != nil {
				errs = append(errs, err)
			}
			for _, v := range r.ExpectStrings {
				if !strings.HasPrefix(v, "$") {
					errs = append(errs, fmt.Errorf("ruletest: expect_strings: %q is not a pattern ($name)", v))
				}
			}
			for v := range r.ExpectOffsets {
				if !strings.HasPrefix(v, "$") {
					errs = append(errs, fmt.Errorf("ruletest: expect_offsets: %q is not a pattern ($name)", v))
				}
			}
		}
	}
	for _, r := range s.NoMatch {
		if len(r.ExpectStrings) > 0 || len(r.ExpectOffsets) > 0 {
			errs = append(errs, fmt.Errorf("ruletest: no_match %.12s: expect_strings and expect_offsets are for match references", r.SHA256))
		}
	}
	return errors.Join(errs...)
}

// Load reads the test file at path; a missing file is an empty spec and
// ok false.
func Load(path string) (s Spec, ok bool, err error) {
	b, err := os.ReadFile(path) //nolint:gosec // the rule's own test file
	if errors.Is(err, os.ErrNotExist) {
		return Spec{}, false, nil
	}
	if err != nil {
		return Spec{}, false, err
	}
	s, err = Parse(b)
	return s, err == nil, err
}

// Encode writes the spec as TOML, with a header comment.
func (s Spec) Encode(rule string) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# %s%s: goals and reference binaries (staticbench rule wizard).\n", rule, TestSuffix)
	b.WriteString("# A match reference must match (with any expect_strings firing at any\n# expect_offsets); a no_match reference must never match.\n")
	if err := toml.NewEncoder(&b).Encode(s); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// TestPath is the test file of the rule file at rulePath.
func TestPath(rulePath, rule string) string {
	return filepath.Join(filepath.Dir(rulePath), rule+TestSuffix)
}

// SaveSpec writes s as rule's test file at path, merging in the
// references an existing file has that s does not (so references added by
// hand are kept), through a temp file and a rename. It returns the spec
// as written.
func SaveSpec(path, rule string, s Spec) (Spec, error) {
	s = s.Clone()
	old, ok, err := Load(path)
	if err != nil {
		return s, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if ok {
		s.Merge(old)
	}
	if err := s.Validate(); err != nil {
		return s, err
	}
	b, err := s.Encode(rule)
	if err != nil {
		return s, err
	}
	return s, fsutil.WriteAtomic(path, b, 0o600)
}
