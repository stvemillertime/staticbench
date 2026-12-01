package publish

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"staticbench/internal/analyze"
	"staticbench/internal/rulesets"
	"staticbench/internal/ruletest"
)

// The library's test status ("a published
// rule that starts failing, for example after a YARA-X upgrade, gets a
// red badge in the library"). Each promotion and each `rule test --all`
// records every tested rule's verdict with what it was tested under: the
// rule's source hash (its text and the helpers it uses), the prelude and
// the YARA-X version. A status recorded under anything else is stale and
// the library says why. It is a cache, not a record: the file lives
// under cache/ and losing it only makes rules "not tested yet".

// StatusFile is the status cache, under the home's cache folder.
const StatusFile = "library/status.json"

// statusMu serializes this process's read-modify-write of the file.
var statusMu sync.Mutex

func (h *Home) statusPath() string {
	if h.Cache == "" {
		return ""
	}
	return filepath.Join(h.Cache, filepath.FromSlash(StatusFile))
}

// LoadStatus reads the status cache; a missing or broken file is empty.
func (h *Home) LoadStatus() map[string]Status {
	out := map[string]Status{}
	p := h.statusPath()
	if p == "" {
		return out
	}
	b, err := os.ReadFile(p) //nolint:gosec // the home's cache
	if err != nil {
		return out
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return map[string]Status{}
	}
	return out
}

func (h *Home) updateStatus(fn func(map[string]Status)) {
	p := h.statusPath()
	if p == "" {
		return
	}
	statusMu.Lock()
	defer statusMu.Unlock()
	m := h.LoadStatus()
	fn(m)
	b, err := json.MarshalIndent(m, "", "  ")
	if err == nil {
		_ = writeAtomic(p, b)
	}
}

// preludeHash is the prelude text's sha256.
func preludeHash(prelude string) string {
	s := sha256.Sum256([]byte(prelude))
	return hex.EncodeToString(s[:])
}

// prodHashes reads the prod set's rules with their source hashes and the
// prelude, without compiling (the library and the status records).
func (h *Home) prodHashes() (map[string]string, string, error) {
	set, err := rulesets.SetFor(h.Rulesets, rulesets.ProdName)
	if err != nil {
		return nil, "", err
	}
	src, err := rulesets.Load(set, filepath.Join(h.prodDir(), filepath.FromSlash(rulesets.PreludeRel)))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]string{}, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	rules, err := src.ReadRules()
	if err != nil {
		return nil, "", err
	}
	out := make(map[string]string, len(rules))
	for _, r := range rules {
		out[r.Name] = hex.EncodeToString(r.SourceHash[:])
	}
	return out, src.Prelude.Raw, nil
}

// statusOf makes a status from a rule's report.
func statusOf(rr *ruletest.RuleReport, rep *ruletest.Report, hash, prelude, via string, at time.Time) Status {
	st := Status{Verdict: rr.Verdict, Why: rr.Why, SourceHash: hash, Prelude: preludeHash(prelude),
		YaraX: analyze.YaraVersion(), Corpus: rep.Corpus, At: at, Via: via}
	if rep.Corpus {
		st.TP, st.FP = rr.Metrics.TPFiles, rr.Metrics.FPFiles
	}
	return st
}

// recordStatus records a promotion's gating test.
func (h *Home) recordStatus(rule string, rep *ruletest.Report, _ bool) {
	if rep == nil {
		return
	}
	rr := rep.Rule(rule)
	if rr == nil {
		return
	}
	hashes, prelude, err := h.prodHashes()
	if err != nil {
		return
	}
	st := statusOf(rr, rep, hashes[rule], prelude, "publish", h.now())
	h.updateStatus(func(m map[string]Status) { m[rule] = st })
}

func (h *Home) forgetStatus(rule string) {
	h.updateStatus(func(m map[string]Status) { delete(m, rule) })
}

// stateOf compares a rule's status with what it would be tested under now.
func stateOf(st Status, ok, hasTest bool, hash, prelude string) (State, string) {
	switch {
	case !ok && !hasTest:
		return StateUntested, "no test file"
	case !ok:
		return StateNever, "R tests every published rule"
	case st.YaraX != analyze.YaraVersion():
		return StateStale, "YARA-X " + st.YaraX + " tested it; now " + analyze.YaraVersion()
	case st.Prelude != preludeHash(prelude):
		return StateStale, "the prelude changed since its test"
	case st.SourceHash != hash:
		return StateStale, "the rule or a helper it uses changed since its test"
	}
	switch st.Verdict {
	case ruletest.Pass:
		return StatePass, ""
	case ruletest.Fail:
		return StateFail, firstOr(st.Why, "failed")
	case ruletest.Untested:
		return StateUntested, "nothing to check"
	}
	return StateIncomplete, firstOr(st.Why, "undecided")
}

func firstOr(s []string, d string) string {
	if len(s) > 0 {
		return s[0]
	}
	return d
}
