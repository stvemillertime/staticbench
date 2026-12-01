// Package cases persists the per-sample Case:
// cases/<sha256>.case holds the sample's
// cart items and navigation history.
//
// Format: one JSON document. The first field is
// "format", "staticbench.case/<version>". Within a version changes are
// additive only: readers ignore fields they do not know, and writers keep
// writing every field they read. A reader refuses a case from a newer
// version (ErrNewer) and the Store never overwrites one, so an older
// staticbench cannot clobber a newer one's case. Older versions are
// upgraded on load by the migrations table.
//
// Writes are atomic: a temporary file in cases/, fsync, rename over the
// case, fsync the directory. Files are 0600 and the directory 0700.
package cases

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"staticbench/internal/evidence"
	"staticbench/internal/fsutil"
)

// Version is the case format this build writes.
const Version = 2

// formatPrefix is the "format" field's prefix; the version follows it.
const formatPrefix = "staticbench.case/"

// MaxHistory caps the history a case keeps (the tab's stack cap).
const MaxHistory = 200

// maxCaseBytes bounds what Load reads: a case is a few KB; anything far
// bigger is not one.
const maxCaseBytes = 64 << 20

var (
	// ErrNewer: the case was written by a newer staticbench. It is not
	// loaded, and the Store will not overwrite it.
	ErrNewer = errors.New("cases: case written by a newer staticbench")
	// ErrFormat: the file is not a staticbench case.
	ErrFormat = errors.New("cases: not a staticbench case")
)

// Location is a place in the sample: what a history entry
// returns to. View is the center view's name ("Hex", "Strings", "Structures",
// "Pivot"), not its index: a saved entry outlives a change of the strip.
type Location struct {
	View      string `json:"view,omitempty"`
	Cursor    int64  `json:"cursor"`
	Anchor    int64  `json:"anchor,omitempty"`
	Top       int64  `json:"top,omitempty"`
	Selecting bool   `json:"selecting,omitempty"`
	Key       string `json:"key,omitempty"`   // selected evidence
	Match     int    `json:"match"`           // its current match, -1 for none
	Pivot     string `json:"pivot,omitempty"` // the Pivot view's key when it was showing
}

// History is the sample's jump history: Entries oldest first, At the
// current one.
type History struct {
	Entries []Location `json:"entries,omitempty"`
	At      int        `json:"at"`
}

// Case is one sample's saved session.
type Case struct {
	Format   string              `json:"format"`
	Sample   evidence.BufferID   `json:"sample"`
	Created  time.Time           `json:"created"`
	Modified time.Time           `json:"modified"`
	NextItem evidence.CartID     `json:"next_item"` // IDs are never reused
	Items    []evidence.CartItem `json:"items"`

	History History `json:"history"`
	// Lineage is set on the case of a derived buffer: how
	// Sample was made, root sample first. Each step names the buffer it
	// made, the source span in the step before (the root sample for the
	// first) and the recipe, so a cart item in a derived buffer can be cited
	// back to the bytes it came from. Empty for a raw file.
	Lineage []Derivation `json:"lineage,omitempty"`
	// Pins are the samples the commonality finder's rows came from when
	// they were added to the cart: true positives the
	// rule wizard's draft starts with as match references. Oldest first,
	// each once.
	Pins []evidence.BufferID `json:"pins,omitempty"`
	// Cluster is what the commonality finder knew of the rows it put in
	// the cart: the samples they came from and which of them
	// has which row. The cluster template tunes its "N of", its
	// guard and its size bound from it. Nil until c on a Common row.
	Cluster *Cluster `json:"cluster,omitempty"`
}

// Cluster is the commonality finder's selection as the cart knows it.
type Cluster struct {
	// Members are the selected samples a cart row came from, the case's
	// own sample left out (it has every row: a row it lacks is not added).
	Members []ClusterMember `json:"members,omitempty"`
	Rows    []ClusterRow    `json:"rows,omitempty"`
}

// ClusterMember is one selected sample as the index listed it.
type ClusterMember struct {
	ID     evidence.BufferID `json:"sha256"`
	Format string            `json:"format,omitempty"`
	Size   int64             `json:"size"`
}

// ClusterRow is one finder row in the cart: the item it became and the
// members that have it.
type ClusterRow struct {
	Item    evidence.CartID     `json:"item"`
	Members []evidence.BufferID `json:"members,omitempty"`
	// Of is how many samples were selected when the row was added and
	// Cover how many of them had it (the case's sample among both).
	Of    int `json:"of"`
	Cover int `json:"cover"`
	// BothWidths: a string the selection holds as ASCII in one sample and
	// as UTF-16LE in another, so a rule for all of them needs both.
	BothWidths bool `json:"both_widths,omitempty"`
}

// Member adds or refreshes a cluster member.
func (c *Cluster) Member(m ClusterMember) {
	for i := range c.Members {
		if c.Members[i].ID == m.ID {
			c.Members[i] = m
			return
		}
	}
	c.Members = append(c.Members, m)
}

// Row adds a row, replacing an earlier one for the same item.
func (c *Cluster) Row(r ClusterRow) {
	for i := range c.Rows {
		if c.Rows[i].Item == r.Item {
			c.Rows[i] = r
			return
		}
	}
	c.Rows = append(c.Rows, r)
}

// Clone is a deep copy; nil for nil.
func (c *Cluster) Clone() *Cluster {
	if c == nil {
		return nil
	}
	cp := Cluster{Members: slices.Clone(c.Members), Rows: slices.Clone(c.Rows)}
	for i := range cp.Rows {
		cp.Rows[i].Members = slices.Clone(cp.Rows[i].Members)
	}
	return &cp
}

// Pin adds id to Pins; false when it is there already.
func (c *Case) Pin(id evidence.BufferID) bool {
	if slices.Contains(c.Pins, id) {
		return false
	}
	c.Pins = append(c.Pins, id)
	return true
}

// Derivation is one step of a derived buffer's lineage.
type Derivation struct {
	Buffer evidence.BufferID `json:"buffer"` // the buffer this step made
	Parent evidence.Span     `json:"parent"` // the source span it was made from
	Recipe string            `json:"recipe"`
}

// New is an empty case for sample.
func New(sample evidence.BufferID, now time.Time) *Case {
	return &Case{Format: formatPrefix + strconv.Itoa(Version), Sample: sample, Created: now, Modified: now, NextItem: 1}
}

// Clone is a deep copy, for handing a snapshot to a writer goroutine.
func (c *Case) Clone() *Case {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Items = slices.Clone(c.Items)
	for i, f := range cp.Items {
		if f.Span != nil {
			s := *f.Span
			cp.Items[i].Span = &s
		}
	}

	cp.History.Entries = slices.Clone(c.History.Entries)
	cp.Lineage = slices.Clone(c.Lineage)
	cp.Pins = slices.Clone(c.Pins)
	cp.Cluster = c.Cluster.Clone()
	return &cp
}

// Item finds a cart item by ID.
func (c *Case) Item(id evidence.CartID) (*evidence.CartItem, bool) {
	for i := range c.Items {
		if c.Items[i].ID == id {
			return &c.Items[i], true
		}
	}
	return nil, false
}

// Carted reports whether any cart item points at evidence key. The
// `carted` profile field reads this.
func (c *Case) Carted(key string) bool {
	if c == nil || key == "" {
		return false
	}
	for i := range c.Items {
		if c.Items[i].Key == key {
			return true
		}
	}
	return false
}

// Find is the item already on exactly this target (key and span), so
// adding the same thing twice finds the first item instead. A span-only
// target also finds the item on that span whose region:sel key the cart
// computed.
func (c *Case) Find(key string, span *evidence.Span) (*evidence.CartItem, bool) {
	for i := range c.Items {
		f := &c.Items[i]
		sameKey := f.Key == key || key == "" && span != nil && evidence.IsSelectionKey(f.Key)
		if !sameKey || (f.Span == nil) != (span == nil) {
			continue
		}
		if span == nil || *f.Span == *span {
			return f, true
		}
	}
	return nil, false
}

// Add appends an item with the next ID and returns it.
func (c *Case) Add(f evidence.CartItem, now time.Time) *evidence.CartItem {
	if c.NextItem == 0 {
		c.NextItem = 1
	}
	f.ID = c.NextItem
	c.NextItem++
	c.Items = append(c.Items, f)
	c.Modified = now
	return &c.Items[len(c.Items)-1]
}

// Remove deletes an item; its ID is not reused.
func (c *Case) Remove(id evidence.CartID, now time.Time) bool {
	i := slices.IndexFunc(c.Items, func(f evidence.CartItem) bool { return f.ID == id })
	if i < 0 {
		return false
	}
	c.Items = slices.Delete(c.Items, i, i+1)
	c.Modified = now
	return true
}

// Restore puts a removed item back with its own ID, at index at (or the
// end), as it was. It reports false, changing nothing, when
// an item with that ID is there already.
func (c *Case) Restore(f evidence.CartItem, at int, now time.Time) bool {
	if slices.ContainsFunc(c.Items, func(g evidence.CartItem) bool { return g.ID == f.ID }) {
		return false
	}
	at = min(max(at, 0), len(c.Items))
	c.Items = slices.Insert(c.Items, at, f)
	c.Modified = now
	return true
}

// version reads "staticbench.case/N".
func version(format string) (int, error) {
	v, ok := strings.CutPrefix(format, formatPrefix)
	if !ok {
		return 0, ErrFormat
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, ErrFormat
	}
	return n, nil
}

// migrations upgrade a case, as the JSON object it is, from version k to
// k+1 (index k-1). They work on the document and not on Case, because
// what an upgrade drops is no longer a field of Case.
var migrations = []func(doc map[string]json.RawMessage) error{migrateV1}

// migrateV1 makes a version 1 case a version 2 one. Version 1 kept
// flags (notes with a purpose and a severity) and marks (bookmarks);
// the cart was the flags whose purpose was "detection" or "both".
// Version 2 keeps the cart alone:
//
//   - a flag with purpose "detection" or "both" stays, as a cart item,
//     without its purpose, severity and times;
//   - a "triage" flag and every mark is dropped, for good: there is no
//     backup (decided with the analyst);
//   - next_flag is kept, and raised past every ID the file had, so the
//     ID of a dropped flag is never given to another item (published
//     rules name items by ID in cart_flags);
//   - a cluster row whose flag is gone goes with it;
//   - the keys are named for what they hold now: flags is items,
//     next_flag is next_item, and a cluster row's flag is its item.
func migrateV1(doc map[string]json.RawMessage) error {
	var flags []json.RawMessage
	if raw, ok := doc["flags"]; ok {
		if err := json.Unmarshal(raw, &flags); err != nil {
			return fmt.Errorf("%w: flags: %w", ErrFormat, err)
		}
	}
	kept := []json.RawMessage{}
	inCart := map[evidence.CartID]bool{}
	seen := map[evidence.CartID]bool{}
	maxID := evidence.CartID(0)
	for _, raw := range flags {
		var head struct {
			ID      evidence.CartID `json:"id"`
			Purpose string          `json:"purpose"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			return fmt.Errorf("%w: a flag: %w", ErrFormat, err)
		}
		if head.ID == 0 || seen[head.ID] {
			return fmt.Errorf("%w: flag id %v repeated or unset", ErrFormat, head.ID)
		}
		seen[head.ID] = true
		maxID = max(maxID, head.ID)
		switch head.Purpose {
		case "triage":
			continue
		case "detection", "both":
		default:
			return fmt.Errorf("%w: %v has no purpose", ErrFormat, head.ID)
		}
		var item map[string]json.RawMessage
		if err := json.Unmarshal(raw, &item); err != nil {
			return fmt.Errorf("%w: %v: %w", ErrFormat, head.ID, err)
		}
		for _, k := range []string{"purpose", "severity", "created", "modified"} {
			delete(item, k)
		}
		b, err := json.Marshal(item)
		if err != nil {
			return err
		}
		kept, inCart[head.ID] = append(kept, b), true
	}
	var err error
	if doc["items"], err = json.Marshal(kept); err != nil {
		return err
	}
	delete(doc, "flags")
	delete(doc, "marks")

	var next evidence.CartID
	if raw, ok := doc["next_flag"]; ok {
		if err := json.Unmarshal(raw, &next); err != nil {
			return fmt.Errorf("%w: next_flag: %w", ErrFormat, err)
		}
	}
	next = max(next, maxID+1)
	if doc["next_item"], err = json.Marshal(next); err != nil {
		return err
	}
	delete(doc, "next_flag")

	if raw, ok := doc["cluster"]; ok && string(raw) != "null" {
		var cl map[string]json.RawMessage
		if err := json.Unmarshal(raw, &cl); err != nil {
			return fmt.Errorf("%w: cluster: %w", ErrFormat, err)
		}
		var rows []json.RawMessage
		if r, ok := cl["rows"]; ok {
			if err := json.Unmarshal(r, &rows); err != nil {
				return fmt.Errorf("%w: cluster rows: %w", ErrFormat, err)
			}
		}
		left := []json.RawMessage{}
		for _, r := range rows {
			var row map[string]json.RawMessage
			var id evidence.CartID
			if err := json.Unmarshal(r, &row); err != nil {
				return fmt.Errorf("%w: a cluster row: %w", ErrFormat, err)
			}
			if err := json.Unmarshal(row["flag"], &id); err != nil {
				return fmt.Errorf("%w: a cluster row's flag: %w", ErrFormat, err)
			}
			if !inCart[id] {
				continue
			}
			row["item"] = row["flag"]
			delete(row, "flag")
			b, err := json.Marshal(row)
			if err != nil {
				return err
			}
			left = append(left, b)
		}
		if cl["rows"], err = json.Marshal(left); err != nil {
			return err
		}
		if doc["cluster"], err = json.Marshal(cl); err != nil {
			return err
		}
	}
	return nil
}

// Decode parses a case and upgrades it to Version. It checks what a
// hand-edited or damaged file could break: the sample and the items' IDs
// (unique, below NextItem) and spans.
func Decode(b []byte) (*Case, error) {
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	v, err := version(probe.Format)
	if err != nil {
		return nil, err
	}
	if v > Version {
		return nil, fmt.Errorf("%w (%s; this build reads up to %d)", ErrNewer, probe.Format, Version)
	}
	if v < Version {
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrFormat, err)
		}
		for k := v; k < Version; k++ {
			if err := migrations[k-1](doc); err != nil {
				return nil, fmt.Errorf("cases: upgrading from version %d: %w", k, err)
			}
		}
		if b, err = json.Marshal(doc); err != nil {
			return nil, err
		}
	}
	var c Case
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFormat, err)
	}
	c.Format = formatPrefix + strconv.Itoa(Version)
	if c.Sample == (evidence.BufferID{}) {
		return nil, fmt.Errorf("%w: no sample", ErrFormat)
	}
	seen := map[evidence.CartID]bool{}
	maxID := evidence.CartID(0)
	for _, f := range c.Items {
		switch {
		case f.ID == 0 || seen[f.ID]:
			return nil, fmt.Errorf("%w: cart item id %v repeated or unset", ErrFormat, f.ID)
		case f.Span != nil && (f.Span.Offset < 0 || f.Span.Length < 0):
			return nil, fmt.Errorf("%w: %v has a negative span", ErrFormat, f.ID)
		}
		seen[f.ID] = true
		maxID = max(maxID, f.ID)
	}
	if c.NextItem <= maxID {
		c.NextItem = maxID + 1
	}

	if n := len(c.History.Entries); n > MaxHistory {
		c.History.Entries = c.History.Entries[n-MaxHistory:]
		c.History.At -= n - MaxHistory
	}
	c.History.At = min(max(c.History.At, 0), max(len(c.History.Entries)-1, 0))
	return &c, nil
}

// Encode renders a case as indented JSON with a trailing newline.
func Encode(c *Case) ([]byte, error) {
	cp := *c
	cp.Format = formatPrefix + strconv.Itoa(Version)
	if cp.Items == nil {
		cp.Items = []evidence.CartItem{}
	}
	b, err := json.MarshalIndent(&cp, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Store is the cases/ directory. Save is safe to call from several
// goroutines (each tea.Cmd runs on its own): writes to one case are
// serialized, and a write older than the last one written is dropped.
type Store struct {
	dir string

	mu      sync.Mutex
	written map[evidence.BufferID]uint64 // the newest seq written per case
	locks   map[evidence.BufferID]*sync.Mutex
	newer   map[evidence.BufferID]bool // cases a newer build wrote: never overwritten
}

// Open returns the store at dir (config.Paths.Cases). The directory is
// created on the first Save.
func Open(dir string) *Store {
	return &Store{dir: dir, written: map[evidence.BufferID]uint64{},
		locks: map[evidence.BufferID]*sync.Mutex{}, newer: map[evidence.BufferID]bool{}}
}

// Dir is the cases directory.
func (s *Store) Dir() string { return s.dir }

// Path is sample's case file.
func (s *Store) Path(sample evidence.BufferID) string {
	return filepath.Join(s.dir, sample.String()+".case")
}

// Load reads sample's case: (nil, nil) when it has none yet.
func (s *Store) Load(sample evidence.BufferID) (*Case, error) {
	p := s.Path(sample)
	fi, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxCaseBytes {
		return nil, fmt.Errorf("%w: %s is %d bytes", ErrFormat, p, fi.Size())
	}
	b, err := os.ReadFile(p) //nolint:gosec // the path is the store's own, named by a sha256
	if err != nil {
		return nil, err
	}
	c, err := Decode(b)
	if errors.Is(err, ErrNewer) {
		s.mu.Lock()
		s.newer[sample] = true
		s.mu.Unlock()
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if c.Sample != sample {
		return nil, fmt.Errorf("%w: %s names sample %s", ErrFormat, p, c.Sample)
	}
	return c, nil
}

func (s *Store) lock(sample evidence.BufferID) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.locks[sample]
	if l == nil {
		l = &sync.Mutex{}
		s.locks[sample] = l
	}
	return l
}

// Save writes c atomically. seq orders the writes of one case: a Save
// whose seq is not newer than the last one written does nothing, so two
// tea.Cmds finishing out of order cannot leave the older snapshot on
// disk.
func (s *Store) Save(c *Case, seq uint64) error {
	l := s.lock(c.Sample)
	l.Lock()
	defer l.Unlock()
	s.mu.Lock()
	stale := seq != 0 && seq <= s.written[c.Sample]
	newer := s.newer[c.Sample]
	s.mu.Unlock()
	if newer {
		return fmt.Errorf("%w: not overwriting %s", ErrNewer, s.Path(c.Sample))
	}
	if stale {
		return nil
	}
	b, err := Encode(c)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.dir, s.Path(c.Sample), b); err != nil {
		return err
	}
	s.mu.Lock()
	s.written[c.Sample] = max(s.written[c.Sample], seq)
	s.mu.Unlock()
	return nil
}

// writeAtomic writes b to path in dir in place (fsutil.WriteAtomic).
func writeAtomic(dir, path string, b []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return fsutil.WriteAtomic(path, b, 0o600)
}
