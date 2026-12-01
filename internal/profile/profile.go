package profile

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"staticbench/internal/evidence"
	"staticbench/internal/fsutil"
	"staticbench/internal/tomlsafe"
)

// Profile is a saved filter plus a sort order.
// One TOML file per profile in profiles/; the file name is its ID.
type Profile struct {
	ID          string   `toml:"-"`
	Name        string   `toml:"name"`
	Description string   `toml:"description,omitempty"`
	Filter      string   `toml:"filter"`
	Sort        []string `toml:"sort"`
	// Rulesets is read from a profile file written before there was one
	// rule set and means nothing: every YARA-X row is
	// prod's. It is not written back.
	Rulesets []string `toml:"rulesets"`
	// Capa and Features show or hide those kinds (the capa and features
	// chips start from them). Unset means shown.
	Capa     bool       `toml:"capa"`
	Features bool       `toml:"features"`
	Strings  StringOpts `toml:"strings"`
	// Thresholds decide the rare badge colour, the rare chip and the
	// Structure view's "!".
	Thresholds Thresholds `toml:"thresholds"`

	Builtin bool   `toml:"-"`
	Path    string `toml:"-"` // the file it came from; "" for a built-in
}

// StringOpts limit which strings a profile shows.
type StringOpts struct {
	MinLen int      `toml:"min_len"`
	Kinds  []string `toml:"kinds"` // ascii, wide, decoded, stack, tight, us (or dotnet); empty: all
}

// StringKinds are the kinds a profile's strings.kinds may name: the
// encoding of a static string, how FLOSS found it, or "us", a .NET
// assembly's user string (#US), which the screen calls dotnet.
var StringKinds = []string{"ascii", "wide", "decoded", "stack", "tight", "us"}

// KindDotnet is another name for the kind "us" in a profile: what the
// Strings view calls it.
const KindDotnet = "dotnet"

// Thresholds are percentages of the corpus totals.
type Thresholds struct {
	// RareGoodPct: a key in fewer goodware files than this (as % of the
	// goodware corpus) is rarer in goodware than the profile threshold
	// (Structure's "!", the rare chip, the badge colour).
	RareGoodPct float64 `toml:"rare_good_pct"`
	// RareMalPct: and in at most this % of the malware corpus, it is rare.
	RareMalPct float64 `toml:"rare_mal_pct"`
}

// DefaultThresholds are the example profile's values.
var DefaultThresholds = Thresholds{RareGoodPct: 0.1, RareMalPct: 0.5}

// MaxFileSize bounds a profile file.
const MaxFileSize = 64 << 10

// DefaultID is the profile a view uses unless config.toml names another:
// everything (the analyst: "I want to see 'all' YARA rule matches by
// default").
const DefaultID = "default"

// allID and prodOnlyID are old names of what the default is now: "all"
// from when the default listed prod's rules alone, "prod-only" from when
// there were other rule sets to leave out. A
// config.toml that names one gets the default.
const (
	allID      = "all"
	prodOnlyID = "prod-only"
)

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidID reports whether id can name a profile file.
func ValidID(id string) bool { return idRE.MatchString(id) && !strings.HasSuffix(id, ".toml") }

// Builtins are the profiles that exist without a file. A file with the
// same ID replaces one.
func Builtins() []*Profile {
	b := func(p Profile) *Profile {
		p.Name, p.Builtin, p.Capa, p.Features = p.ID, true, true, true
		if p.Thresholds == (Thresholds{}) {
			p.Thresholds = DefaultThresholds
		}
		return &p
	}
	return []*Profile{
		b(Profile{ID: DefaultID, Description: "Everything, most diagnostic first", Sort: DefaultSort.Strings()}),
		b(Profile{ID: "no-goodware", Description: "Indexed evidence never seen in goodware",
			Filter: `good == 0`, Sort: DefaultSort.Strings()}),
		b(Profile{ID: "rare-mal", Description: "Rare in malware, absent from goodware, all engines",
			Filter: `good == 0 and mal <= 50 and not tags ~ "hunt*"`, Sort: DefaultSort.Strings(), Strings: StringOpts{MinLen: 6, Kinds: StringKinds}}),
		b(Profile{ID: "carted", Description: "Only the evidence in the detection cart",
			Filter: `carted`, Sort: DefaultSort.Strings()}),
	}
}

// builtinLabels are the plain words a section's chip says for the
// built-ins; their IDs stay what config.toml
// and profile files name.
var builtinLabels = map[string]string{
	DefaultID:     "all",
	"no-goodware": "no goodware",
	"rare-mal":    "rare",
	"carted":      "in cart",
}

// LabelFor is Label on the section of kind k: the same on each.
func (p *Profile) LabelFor(evidence.Kind) string { return p.Label() }

// SameFor reports whether p and q list the same evidence of kind k in
// the same order. A section's chip offers only the first of such a pair.
// On YARA-X and Strings every profile is offered: a profile of the
// analyst's own is never hidden behind a built-in that reads the same.
func (p *Profile) SameFor(q *Profile, k evidence.Kind) bool {
	if k == evidence.KindYaraRule || k == evidence.KindString {
		return false
	}
	return p.Filter == q.Filter && slices.Equal(p.Sort, q.Sort) && p.Thresholds == q.Thresholds &&
		p.Capa == q.Capa && p.Features == q.Features
}

// Label is what a chip says for p: a built-in's plain words, else its ID.
func (p *Profile) Label() string {
	if p.Builtin {
		if l, ok := builtinLabels[p.ID]; ok {
			return l
		}
	}
	return p.ID
}

// Validate checks p: its ID, filter, sort, string kinds and thresholds.
func (p *Profile) Validate() error {
	if !ValidID(p.ID) {
		return fmt.Errorf("profile ID %q: use letters, digits, . _ - (at most 64)", p.ID)
	}
	if _, err := Compile(p.Filter); err != nil {
		var qe *Error
		if errors.As(err, &qe) {
			return fmt.Errorf("filter: %w\n  %s", err, strings.ReplaceAll(qe.Caret(), "\n", "\n  "))
		}
		return fmt.Errorf("filter: %w", err)
	}
	if _, err := ParseSort(p.Sort); err != nil {
		return err
	}
	for _, k := range p.Strings.Kinds {
		if !slices.Contains(StringKinds, k) && k != KindDotnet {
			return fmt.Errorf("strings.kinds: unknown kind %q (%s, %s)", k, strings.Join(StringKinds, ", "), KindDotnet)
		}
	}
	if p.Strings.MinLen < 0 || p.Strings.MinLen > 4096 {
		return fmt.Errorf("strings.min_len %d: want 0..4096", p.Strings.MinLen)
	}
	if t := p.Thresholds; t.RareGoodPct < 0 || t.RareGoodPct > 100 || t.RareMalPct < 0 || t.RareMalPct > 100 {
		return fmt.Errorf("thresholds: percentages must be within 0..100")
	}
	return nil
}

// Decode reads one profile file's bytes. Unknown keys are returned as
// warnings (a typo such as "filtre" would otherwise be silent).
func Decode(id string, data []byte) (*Profile, []string, error) {
	if len(data) > MaxFileSize {
		return nil, nil, fmt.Errorf("profile %s: larger than %d bytes", id, MaxFileSize)
	}
	p := &Profile{ID: id}
	md, err := tomlsafe.Decode(data, p)
	if err != nil {
		return nil, nil, fmt.Errorf("profile %s: %w", id, err)
	}
	if !md.IsDefined("capa") {
		p.Capa = true
	}
	if !md.IsDefined("features") {
		p.Features = true
	}
	if !md.IsDefined("thresholds", "rare_good_pct") {
		p.Thresholds.RareGoodPct = DefaultThresholds.RareGoodPct
	}
	if !md.IsDefined("thresholds", "rare_mal_pct") {
		p.Thresholds.RareMalPct = DefaultThresholds.RareMalPct
	}
	if p.Name == "" {
		p.Name = id
	}
	var warn []string
	for _, k := range md.Undecoded() {
		warn = append(warn, fmt.Sprintf("profile %s: unknown key %q (ignored)", id, k.String()))
	}
	if p.Name != id {
		warn = append(warn, fmt.Sprintf("profile %s: name %q differs from the file name; the file name is its ID", id, p.Name))
	}
	if err := p.Validate(); err != nil {
		return nil, warn, fmt.Errorf("profile %s: %w", id, err)
	}
	return p, warn, nil
}

// Set is every available profile: the built-ins, then profiles/*.toml
// (a file replaces a built-in of the same ID).
type Set struct {
	list []*Profile
	// Problems are the files that did not load and the warnings of those
	// that did, for the status bar and stderr.
	Problems []string
}

// NewSet is the built-ins plus extra (files win).
func NewSet(extra ...*Profile) *Set {
	s := &Set{}
	for _, p := range Builtins() {
		s.Put(p)
	}
	for _, p := range extra {
		s.Put(p)
	}
	return s
}

// LoadDir is NewSet with every *.toml in dir. A missing dir is no
// profiles; a bad file is skipped and reported in Problems.
func LoadDir(dir string) *Set {
	s := NewSet()
	if dir == "" {
		return s
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.Problems = append(s.Problems, fmt.Sprintf("profiles: %v", err))
		}
		return s
	}
	for _, de := range ents {
		name := de.Name()
		id, ok := strings.CutSuffix(name, ".toml")
		if !ok || de.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		if !ValidID(id) {
			s.Problems = append(s.Problems, fmt.Sprintf("profiles/%s: not a valid profile ID (letters, digits, . _ -)", name))
			continue
		}
		path := filepath.Join(dir, name)
		data, err := readSmall(path)
		if err != nil {
			s.Problems = append(s.Problems, fmt.Sprintf("profiles/%s: %v", name, err))
			continue
		}
		p, warn, err := Decode(id, data)
		s.Problems = append(s.Problems, warn...)
		if err != nil {
			s.Problems = append(s.Problems, err.Error())
			continue
		}
		p.Path = path
		s.Put(p)
	}
	return s
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a profile under the staticbench home
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if st.Size() > MaxFileSize {
		return nil, fmt.Errorf("larger than %d bytes", MaxFileSize)
	}
	buf := make([]byte, st.Size())
	n, err := f.Read(buf)
	if err != nil && n != len(buf) {
		return nil, err
	}
	return buf[:n], nil
}

// Put adds p, replacing a profile with its ID.
func (s *Set) Put(p *Profile) {
	if i := slices.IndexFunc(s.list, func(q *Profile) bool { return q.ID == p.ID }); i >= 0 {
		s.list[i] = p
		return
	}
	s.list = append(s.list, p)
}

// Get looks a profile up by ID.
func (s *Set) Get(id string) (*Profile, bool) {
	for _, p := range s.list {
		if p.ID == id {
			return p, true
		}
	}
	if id == allID || id == prodOnlyID {
		return s.Get(DefaultID)
	}
	return nil, false
}

// List is every profile: built-ins in their order, then files by ID.
func (s *Set) List() []*Profile {
	out := slices.Clone(s.list)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Builtin != out[j].Builtin {
			return out[i].Builtin
		}
		if out[i].Builtin {
			return false
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Encode is p as profile TOML.
func Encode(p *Profile) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("# staticbench filter profile; the file name is its ID.\n")
	cp := *p
	cp.Name = p.ID
	if err := toml.NewEncoder(&b).Encode(fileForm(&cp)); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// fileForm orders the keys as the example profile does.
func fileForm(p *Profile) any {
	type thresholds struct {
		RareGoodPct float64 `toml:"rare_good_pct"`
		RareMalPct  float64 `toml:"rare_mal_pct"`
	}
	type strs struct {
		MinLen int      `toml:"min_len"`
		Kinds  []string `toml:"kinds"`
	}
	return struct {
		Name        string     `toml:"name"`
		Description string     `toml:"description,omitempty"`
		Filter      string     `toml:"filter"`
		Sort        []string   `toml:"sort"`
		Capa        bool       `toml:"capa"`
		Features    bool       `toml:"features"`
		Strings     strs       `toml:"strings"`
		Thresholds  thresholds `toml:"thresholds"`
	}{p.Name, p.Description, p.Filter, nonNil(p.Sort), p.Capa, p.Features,
		strs{p.Strings.MinLen, nonNil(p.Strings.Kinds)}, thresholds(p.Thresholds)}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Save writes p to dir/<ID>.toml atomically (temporary file, fsync,
// rename), 0600 in a 0700 dir.
func Save(dir string, p *Profile) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	data, err := Encode(p)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, p.ID+".toml")
	if err := fsutil.WriteAtomic(path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}
