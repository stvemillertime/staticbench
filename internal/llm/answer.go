package llm

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Answer is the structured answer every task returns.
// Only an Answer that passes Decode and Check is shown; text outside it is
// dropped.
type Answer struct {
	Subject          string       `json:"subject"`
	Classification   string       `json:"classification"`
	Summary          string       `json:"summary"`
	Hypotheses       []Hypothesis `json:"hypotheses"`
	DecodedArtifacts []Artifact   `json:"decoded_artifacts"`
	RuleFragments    []string     `json:"suggested_rule_fragments"`
	ProposedRecipes  []Recipe     `json:"proposed_recipes"`
	NextSteps        []string     `json:"next_steps"`
	// DraftedRules and DraftedPlugins are the help tasks':
	// whole rules, which staticbench compiles against the prelude and
	// tests, and a plugin's files, which staticbench writes under
	// plugins/_drafts/<name>/ and checks. Other tasks leave them empty.
	DraftedRules   []DraftRule   `json:"drafted_rules"`
	DraftedPlugins []PluginDraft `json:"drafted_plugins"`
}

// DraftRule is a whole YARA-X rule the agent drafted: no import lines
// (the prelude has them), one rule called Name.
type DraftRule struct {
	Name string `json:"name"`
	Text string `json:"text"`
	Why  string `json:"why"`
}

// PluginDraft is a plugin the agent drafted: its name, kind and files.
// staticbench writes it only under plugins/_drafts/<name>/, never builds
// it and never switches it on.
type PluginDraft struct {
	Name  string      `json:"name"`
	Kind  string      `json:"kind"`
	Files []DraftFile `json:"files"`
	Why   string      `json:"why"`
}

// DraftFile is one file of a plugin draft, by its path in the folder.
type DraftFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Hypothesis is one claim with its support.
type Hypothesis struct {
	ID           string    `json:"id"`
	Claim        string    `json:"claim"`
	Confidence   int       `json:"confidence"`
	Spans        []SpanRef `json:"supporting_spans"`
	ToolEvidence []string  `json:"tool_evidence"`
}

// SpanRef is a range of a buffer the answer may cite: the sample, or a
// buffer a tool made in this turn.
type SpanRef struct {
	Buffer string `json:"buffer"`
	Offset int64  `json:"offset"`
	Length int64  `json:"length"`
}

// Artifact is a decoded buffer the answer points at.
type Artifact struct {
	Buffer      string `json:"buffer"`
	Description string `json:"description"`
}

// Recipe is a proposed recipe: transform steps over a span, never applied
// by the host.
type Recipe struct {
	Buffer string `json:"buffer"`
	Offset int64  `json:"offset"`
	Length int64  `json:"length"`
	Steps  string `json:"steps"`
	Why    string `json:"why"`
}

// Classifications is the fixed vocabulary of Answer.Classification.
var Classifications = []string{
	"code", "string_decoder", "xor_encoded_config", "compressed",
	"encrypted_high_entropy", "string_table", "import_thunks",
	"resource_data", "api_hashing", "crypto_routine", "network_config",
	"embedded_executable", "script", "packer_stub", "anti_analysis",
	"benign_library", "padding", "rule", "unknown",
}

// AnswerSchema is the answer's JSON Schema, sent as the request's output
// schema and shown read-only in Settings as part of the fixed core.
//
//go:embed schema/answer.json
var AnswerSchema []byte

// Limits on an answer's size. An answer over them is refused like a
// malformed one: the card has to stay readable.
const (
	maxSummary    = 2000
	maxText       = 1000
	maxList       = 16
	maxSpans      = 16
	maxFragment   = 400
	maxAnswerSize = 256 << 10

	maxDraftRules    = 4
	MaxDraftRuleText = 16 << 10
	maxDraftPlugins  = 1
	maxDraftFiles    = 12
	MaxDraftFile     = 64 << 10
	maxDraftTotal    = 192 << 10
)

// ErrNoJSON is an answer with no JSON object in it.
var ErrNoJSON = errors.New("llm: no JSON object in the answer")

// Decode reads an answer from a model's final text. The first JSON object
// in it is the answer; anything before or after it (a preamble, a code
// fence) is dropped. Unknown fields, a second value inside the object's
// text and a wrong type are errors. Decode never panics (FuzzDecodeAnswer).
func Decode(text string) (*Answer, error) {
	if len(text) > maxAnswerSize {
		return nil, fmt.Errorf("llm: answer is %d bytes, over %d", len(text), maxAnswerSize)
	}
	obj, ok := firstObject(text)
	if !ok {
		return nil, ErrNoJSON
	}
	dec := json.NewDecoder(bytes.NewReader(obj))
	dec.DisallowUnknownFields()
	var a Answer
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("llm: answer: %w", err)
	}
	return &a, nil
}

// firstObject is the first balanced {...} in s, strings and escapes
// respected.
func firstObject(s string) ([]byte, bool) {
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return nil, false
	}
	depth, inStr, esc := 0, false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		switch {
		case esc:
			esc = false
		case inStr && c == '\\':
			esc = true
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return []byte(s[start : i+1]), true
			}
		}
	}
	return nil, false
}

// Known is what an answer may cite: the buffers it may name with their
// sizes, and the tool calls made in the turn ("run_transform#2").
type Known struct {
	Buffers map[string]int64
	Calls   map[string]bool
}

var (
	hypID      = regexp.MustCompile(`^H[0-9]{1,3}$`)
	reBufferID = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reRuleName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	reImport   = regexp.MustCompile(`(?m)^\s*import\s+"`)
	// rePluginName is plugin.ValidName's grammar.
	rePluginName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	rePathPart   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
)

// PluginKinds are the kinds a plugin draft may be (plugin.Kinds).
var PluginKinds = []string{"engine", "view", "transform"}

// Check holds the answer to the schema's rules beyond its types: the
// subject is the one asked about, the classification is in the
// vocabulary, confidences are 0…100, hypothesis ids are H1…, distinct, and
// not rejected, every span is inside a buffer the turn knows, and every
// tool_evidence names a call that was made. All problems are reported, so
// the retry can fix them at once.
func (a *Answer) Check(subject string, k Known, rejected []string) error {
	var errs []error
	bad := func(f string, args ...any) { errs = append(errs, fmt.Errorf(f, args...)) }
	if a.Subject != subject {
		bad("subject is %q, the question was about %q", a.Subject, subject)
	}
	if !slices.Contains(Classifications, a.Classification) {
		bad("classification %q is not one of: %s", a.Classification, strings.Join(Classifications, ", "))
	}
	if strings.TrimSpace(a.Summary) == "" {
		bad("summary is empty")
	} else if len(a.Summary) > maxSummary {
		bad("summary is over %d bytes", maxSummary)
	}
	if len(a.Hypotheses) > maxList {
		bad("%d hypotheses, at most %d", len(a.Hypotheses), maxList)
	}
	ids := map[string]bool{}
	for i, h := range a.Hypotheses {
		at := fmt.Sprintf("hypotheses[%d]", i)
		switch {
		case !hypID.MatchString(h.ID):
			bad("%s.id %q is not H<n>", at, h.ID)
		case ids[h.ID]:
			bad("%s.id %s is used twice", at, h.ID)
		case slices.Contains(rejected, h.ID):
			bad("%s.id %s was rejected by the analyst; do not offer it again", at, h.ID)
		}
		ids[h.ID] = true
		if strings.TrimSpace(h.Claim) == "" || len(h.Claim) > maxText {
			bad("%s.claim is empty or over %d bytes", at, maxText)
		}
		if h.Confidence < 0 || h.Confidence > 100 {
			bad("%s.confidence %d is not 0…100", at, h.Confidence)
		}
		if len(h.Spans) > maxSpans {
			bad("%s has %d spans, at most %d", at, len(h.Spans), maxSpans)
		}
		for j, s := range h.Spans {
			if err := k.span(s); err != nil {
				bad("%s.supporting_spans[%d]: %v", at, j, err)
			}
		}
		for _, t := range h.ToolEvidence {
			if !k.Calls[t] {
				bad("%s.tool_evidence %q names no tool call of this turn", at, t)
			}
		}
	}
	if len(a.DecodedArtifacts) > maxList {
		bad("%d decoded_artifacts, at most %d", len(a.DecodedArtifacts), maxList)
	}
	for i, d := range a.DecodedArtifacts {
		if _, ok := k.Buffers[d.Buffer]; !ok {
			bad("decoded_artifacts[%d].buffer %q is no buffer of this turn", i, d.Buffer)
		}
		if len(d.Description) > maxText {
			bad("decoded_artifacts[%d].description is over %d bytes", i, maxText)
		}
	}
	if len(a.RuleFragments) > maxList {
		bad("%d suggested_rule_fragments, at most %d", len(a.RuleFragments), maxList)
	}
	for i, f := range a.RuleFragments {
		if len(f) > maxFragment || strings.Contains(f, "\n") {
			bad("suggested_rule_fragments[%d] is over %d bytes or more than one line", i, maxFragment)
		}
	}
	if len(a.ProposedRecipes) > maxList {
		bad("%d proposed_recipes, at most %d", len(a.ProposedRecipes), maxList)
	}
	for i, r := range a.ProposedRecipes {
		if err := k.span(SpanRef{Buffer: r.Buffer, Offset: r.Offset, Length: r.Length}); err != nil {
			bad("proposed_recipes[%d]: %v", i, err)
		}
		if strings.TrimSpace(r.Steps) == "" || len(r.Steps) > maxText {
			bad("proposed_recipes[%d].steps is empty or over %d bytes", i, maxText)
		}
	}
	if len(a.NextSteps) > maxList {
		bad("%d next_steps, at most %d", len(a.NextSteps), maxList)
	}
	for i, s := range a.NextSteps {
		if len(s) > maxText {
			bad("next_steps[%d] is over %d bytes", i, maxText)
		}
	}
	if len(a.DraftedRules) > maxDraftRules {
		bad("%d drafted_rules, at most %d", len(a.DraftedRules), maxDraftRules)
	}
	names := map[string]bool{}
	for i, r := range a.DraftedRules {
		at := fmt.Sprintf("drafted_rules[%d]", i)
		switch {
		case !reRuleName.MatchString(r.Name):
			bad("%s.name %q is not a rule identifier", at, clip(r.Name, 40))
		case names[r.Name]:
			bad("%s.name %s is used twice", at, r.Name)
		}
		names[r.Name] = true
		switch {
		case strings.TrimSpace(r.Text) == "" || len(r.Text) > MaxDraftRuleText:
			bad("%s.text is empty or over %d bytes", at, MaxDraftRuleText)
		case reImport.MatchString(r.Text):
			bad("%s.text has an import line: rules in staticbench never import; the prelude has the modules", at)
		case reRuleName.MatchString(r.Name) && !regexp.MustCompile(`\brule\s+`+r.Name+`\b`).MatchString(r.Text):
			bad("%s.text does not define rule %s", at, r.Name)
		}
		if len(r.Why) > maxText {
			bad("%s.why is over %d bytes", at, maxText)
		}
	}
	if len(a.DraftedPlugins) > maxDraftPlugins {
		bad("%d drafted_plugins, at most %d", len(a.DraftedPlugins), maxDraftPlugins)
	}
	for i, p := range a.DraftedPlugins {
		for _, e := range p.check() {
			bad("drafted_plugins[%d]%s", i, e)
		}
	}
	return errors.Join(errs...)
}

// check is what is wrong with a plugin draft, each problem a suffix of
// "drafted_plugins[i]".
func (p PluginDraft) check() []string {
	var out []string
	bad := func(f string, args ...any) { out = append(out, fmt.Sprintf(f, args...)) }
	if !rePluginName.MatchString(p.Name) {
		bad(".name %q is not a plugin name (lower-case letters, digits, - and _, 32 at most)", clip(p.Name, 40))
	}
	if !slices.Contains(PluginKinds, p.Kind) {
		bad(".kind %q is not one of: %s", clip(p.Kind, 20), strings.Join(PluginKinds, ", "))
	}
	if len(p.Why) > maxText {
		bad(".why is over %d bytes", maxText)
	}
	if len(p.Files) == 0 || len(p.Files) > maxDraftFiles {
		bad(" has %d files, 1 to %d", len(p.Files), maxDraftFiles)
	}
	seen := map[string]bool{}
	total, manifest := 0, false
	for j, f := range p.Files {
		at := fmt.Sprintf(".files[%d]", j)
		if err := CheckDraftPath(f.Path); err != nil {
			bad("%s.path: %v", at, err)
		} else if seen[strings.ToLower(f.Path)] {
			bad("%s.path %s is there twice", at, f.Path)
		}
		seen[strings.ToLower(f.Path)] = true
		if f.Path == "plugin.toml" {
			manifest = true
		}
		if len(f.Content) > MaxDraftFile {
			bad("%s.content is over %d bytes", at, MaxDraftFile)
		}
		total += len(f.Content)
	}
	if total > maxDraftTotal {
		bad(" files are %d bytes together, over %d", total, maxDraftTotal)
	}
	if len(p.Files) > 0 && !manifest {
		bad(" has no plugin.toml")
	}
	return out
}

// CheckDraftPath holds a plugin draft's file path to a relative path
// inside its folder: forward slashes, no "..", nothing hidden, no
// absolute path or drive, 4 parts at most.
func CheckDraftPath(path string) error {
	if path == "" || len(path) > 200 {
		return errors.New("empty or over 200 bytes")
	}
	if strings.ContainsAny(path, "\\:\x00") {
		return fmt.Errorf("%q has a \\, : or NUL; use / between folders", clip(path, 60))
	}
	parts := strings.Split(path, "/")
	if len(parts) > 4 {
		return fmt.Errorf("%q is more than 4 folders deep", clip(path, 60))
	}
	for _, s := range parts {
		if !rePathPart.MatchString(s) || s == "." || s == ".." {
			return fmt.Errorf("%q: each part is letters, digits, _ . and -, not starting with . or -", clip(path, 60))
		}
	}
	return nil
}

func (k Known) span(s SpanRef) error {
	size, ok := k.Buffers[s.Buffer]
	switch {
	case !reBufferID.MatchString(s.Buffer):
		return fmt.Errorf("buffer %q is not a sha256", s.Buffer)
	case !ok:
		return fmt.Errorf("buffer %s… is no buffer of this turn", s.Buffer[:12])
	case s.Offset < 0 || s.Length <= 0 || s.Offset > size || s.Length > size-s.Offset:
		return fmt.Errorf("span %d+%d is outside the buffer (%d bytes)", s.Offset, s.Length, size)
	}
	return nil
}
