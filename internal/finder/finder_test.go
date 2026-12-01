package finder

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"staticbench/internal/chaff"
	"staticbench/internal/code/codesig"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// fakeChaff knows a fixed set of strings, as a filter built from the
// goodware would.
type fakeChaff map[string]bool

func (f fakeChaff) Score(s string) chaff.Score {
	if f[s] {
		return chaff.Score{Verdict: chaff.ExactHit, Files: 3}
	}
	return chaff.Score{}
}

func member(t testing.TB, data []byte, keys ...string) Member {
	t.Helper()
	f, _ := parsers.Parse(data)
	x, err := Sample(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	return Member{ID: sha256.Sum256(data), X: x, Data: data, Keys: keys}
}

// wide is s as UTF-16LE.
func wide(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

// inFile reports whether the item is in data, as a YARA-X scan would
// find it: the string as ASCII or UTF-16LE, the pattern anywhere.
func inFile(it *Item, data []byte) bool {
	switch it.Kind {
	case KindString:
		return bytes.Contains(data, []byte(it.Text)) || bytes.Contains(data, wide(it.Text))
	case KindGram:
		return matchAt(it.Pattern, data) >= 0
	}
	return false
}

func matchAt(p codesig.Pattern, data []byte) int {
	for i := 0; i+p.Len() <= len(data); i++ {
		if data[i] == p.Bytes[0] && p.Match(data[i:]) {
			return i
		}
	}
	return -1
}

// scanGood is the confirming scan: how many goodware files hold each
// unconfirmed item.
func scanGood(r *Result, good [][]byte) map[string]int {
	out := map[string]int{}
	for _, it := range r.Unconfirmed() {
		n := 0
		for _, g := range good {
			if inFile(&it, g) {
				n++
			}
		}
		out[it.ID] = n
	}
	return out
}

const (
	keyRich   = "feature:sb.pe.rich.hash=51e0aa3b51e0aa3b51e0aa3b51e0aa3b"
	keyNSec   = "feature:pe.number_of_sections=5"
	keyCapa   = "capa:encrypt data using RC4 KSA"
	keyRule   = "yara:prod/MAL_Win_Drift_Loader"
	keyOwn    = "feature:sb.pe.authentihash=aa"
	keyGenric = "feature:pe.imports=kernel32.dll!sleep"
)

func prevalence(_ context.Context, keys []string) (map[string]evidence.Prevalence, error) {
	all := map[string]evidence.Prevalence{
		keyRich:   {MalFiles: 4},
		keyNSec:   {MalFiles: 9000, GoodFiles: 7000}, // every file has it
		keyCapa:   {MalFiles: 3},
		keyRule:   {MalFiles: 4},
		keyGenric: {MalFiles: 40000}, // no goodware, but half the corpus
	}
	out := map[string]evidence.Prevalence{}
	for _, k := range keys {
		if p, ok := all[k]; ok {
			out[k] = p
		}
	}
	return out, nil
}

func row(rows []Item, id string) (int, *Item) {
	for i := range rows {
		if rows[i].ID == id {
			return i, &rows[i]
		}
	}
	return -1, nil
}

// TestCluster is the finder's done-when on a synthetic cluster: the
// planted shared string, masked n-gram and feature rank top, and what
// goodware has is dropped by the index, the chaff filter and the
// confirming scan.
func TestCluster(t *testing.T) {
	c := gen.Cluster(4, 6<<10, 4<<10, 7)
	var ms []Member
	for i, d := range c.Members {
		keys := []string{keyRich, keyNSec, keyRule, keyGenric, keyOwn + string(rune('a'+i))}
		if i < 3 {
			keys = append(keys, keyCapa)
		}
		ms = append(ms, member(t, d, keys...))
	}
	env := Env{Prevalence: prevalence, Chaff: fakeChaff{c.GoodChaff: true}}
	res, err := Run(context.Background(), ms, Options{}, env)
	if err != nil {
		t.Fatal(err)
	}
	if res.N != 4 || res.Need != 2 {
		t.Fatalf("N %d, need %d", res.N, res.Need)
	}

	// Before the confirming scan: the index dropped the feature every
	// file has, the chaff filter the string it knows.
	if res.Dropped.Goodware != 1 || res.Dropped.Chaff != 1 {
		t.Errorf("dropped %+v, want 1 by the index and 1 by the chaff filter", res.Dropped)
	}
	if i, _ := row(res.Items, keyNSec); i >= 0 {
		t.Errorf("%s is listed: goodware has it", keyNSec)
	}
	if i, _ := row(res.Items, "s:"+c.GoodChaff); i >= 0 {
		t.Errorf("%q is listed: the chaff filter knows it", c.GoodChaff)
	}
	// The string and the runtime code only a scan finds are still there,
	// unconfirmed.
	if _, it := row(res.Items, "s:"+c.GoodString); it == nil || it.GoodKnown {
		t.Fatalf("%q before the scan: %+v, want it listed and unconfirmed", c.GoodString, it)
	}
	runtime := 0
	for _, it := range res.Unconfirmed() {
		if it.Kind == KindGram && matchAt(it.Pattern, c.Runtime) >= 0 {
			runtime++
		}
	}
	if runtime == 0 {
		t.Fatal("no n-gram of the runtime code is listed before the scan: the fixture plants nothing for it to drop")
	}

	res.Confirm(scanGood(res, c.Good))
	rows := res.Rows()
	if len(rows) == 0 {
		t.Fatal("no rows")
	}
	for i := range rows {
		it := &rows[i]
		if it.Kind.Scanned() {
			if !it.GoodKnown || it.Good != 0 {
				t.Errorf("row %d %s: good %d known %v after the scan", i, it.Label(), it.Good, it.GoodKnown)
			}
			for _, g := range c.Good {
				if inFile(it, g) {
					t.Errorf("row %d %s is in a goodware file", i, it.Label())
				}
			}
		}
		if i > 0 && rows[i-1].Score < it.Score {
			t.Errorf("row %d scores %.3f after %.3f", i, it.Score, rows[i-1].Score)
		}
	}
	if i, _ := row(rows, "s:"+c.GoodString); i >= 0 {
		t.Errorf("%q is still listed after the scan found it in goodware", c.GoodString)
	}
	if res.Dropped.Scanned == 0 {
		t.Error("the scan dropped nothing")
	}

	// The planted string is the first row: every member, no goodware.
	if it := &rows[0]; it.Kind != KindString || it.Text != c.String || it.Cover != 4 || !it.ASCII || it.Wide {
		t.Errorf("first row %s (%+v), want the planted string %q in 4 of 4", it.Label(), it, c.String)
	}
	// The planted wide string is found as wide.
	if _, it := row(rows, "s:"+c.Wide); it == nil || !it.Wide || it.ASCII || it.Cover != 4 {
		t.Errorf("the planted wide string: %+v", it)
	}
	// The string three of four have is listed below them, as 3/4.
	pi, p := row(rows, "s:"+c.Partial)
	if p == nil || p.Cover != 3 || p.Members != 0b0111 {
		t.Fatalf("the partial string: %+v, want 3 of 4 (members 0111)", p)
	}
	if wi, _ := row(rows, "s:"+c.Wide); pi < wi {
		t.Errorf("the 3/4 string at row %d is above the 4/4 wide string at %d", pi, wi)
	}

	// The n-gram rows start with the planted code: the technique's
	// function, the same bytes in every member, and the group's
	// function, whose row has wildcards over the operands that differ
	// from build to build and still covers every member.
	var top *Item
	for i := range rows {
		it := &rows[i]
		if it.Kind != KindGram {
			continue
		}
		if top == nil {
			top = it
		}
		// Every n-gram row matches each member it claims, where Locate
		// says, and the window it names starts and ends on instructions.
		for m, d := range c.Members {
			l, ok := res.Locate(it, m)
			if has := it.Members&(1<<m) != 0; ok != has {
				t.Fatalf("%s: Locate in member %d = %v, members %b", it.Label(), m, ok, it.Members)
			}
			if !ok {
				continue
			}
			if !it.Pattern.Match(d[l.Offset:]) || l.Length != int64(it.Pattern.Len()) {
				t.Errorf("%s does not match member %d at %#x", it.Label(), m, l.Offset)
			}
			if w := l.Window; w.Offset > l.Offset || w.End() < l.Offset+l.Length || w.BufferID != ms[m].ID {
				t.Errorf("%s: window %+v does not hold %#x+%d", it.Label(), w, l.Offset, l.Length)
			}
		}
	}
	if top == nil {
		t.Fatal("no n-gram row")
	}
	inFunc := func(it *Item) bool {
		l, _ := res.Locate(it, 0)
		return l.Offset >= c.CodeAt[0] && l.Offset+l.Length <= c.CodeAt[0]+int64(len(c.Code))
	}
	if !inFunc(top) && matchAt(top.Pattern, c.TechCode) < 0 || top.Cover != 4 {
		t.Errorf("the first n-gram %s is not planted code in 4 of 4", top.Label())
	}
	var fn *Item
	for i := range rows {
		it := &rows[i]
		if it.Kind != KindGram {
			continue
		}
		if inFunc(it) {
			fn = it
			break
		}
		if matchAt(it.Pattern, c.TechCode) < 0 {
			t.Errorf("n-gram %s, which is not planted code, is above the planted function's", it.Label())
		}
	}
	if fn == nil {
		t.Fatal("no n-gram row in the planted function")
	}
	if l, _ := res.Locate(fn, 0); fn.Cover != 4 || !strings.Contains(fn.Pattern.Hex(), "?") || bytes.Contains(c.Members[1], c.Members[0][l.Offset:l.Offset+l.Length]) {
		t.Errorf("the planted function's n-gram %s (cover %d): want wildcards over operands that differ between the builds, in 4 of 4", fn.Label(), fn.Cover)
	}
	// Overlapping windows were collapsed: no two n-gram rows within
	// gramNear of each other in member 0.
	var at []int64
	for i := range res.Items {
		if it := &res.Items[i]; it.Kind == KindGram {
			if l, ok := res.Locate(it, 0); ok && it.home == 0 {
				at = append(at, l.Offset)
			}
		}
	}
	slices.Sort(at)
	for i := 1; i < len(at); i++ {
		if at[i]-at[i-1] < GramMin {
			t.Errorf("n-gram rows at %#x and %#x overlap", at[i-1], at[i])
		}
	}
	if res.Dropped.Overlap == 0 {
		t.Error("no overlapping n-gram was collapsed")
	}

	// The planted feature is the first key row, above the rule, the capa
	// match three have, and the feature half the corpus carries; a key
	// one member has is not listed.
	fi, f := row(rows, keyRich)
	ri, _ := row(rows, keyRule)
	ci, cp := row(rows, keyCapa)
	gi, _ := row(rows, keyGenric)
	if f == nil || f.Kind != KindFeature || f.Cover != 4 || f.Good != 0 || !f.GoodKnown || f.Mal != 4 {
		t.Fatalf("the planted feature: %+v", f)
	}
	for i := range rows[:fi] {
		if !rows[i].Kind.Scanned() {
			t.Errorf("key row %s is above the planted feature", rows[i].Label())
		}
	}
	if !(fi < ri && ri < ci && ci < gi) || cp.Cover != 3 {
		t.Errorf("key rows: feature %d, rule %d, capa %d (cover %d), generic %d; want that order", fi, ri, ci, cp.Cover, gi)
	}
	if i, _ := row(res.Items, keyOwn+"a"); i >= 0 {
		t.Error("a key one member has is listed")
	}
	if res.Dropped.Coverage != 4 {
		t.Errorf("%d keys dropped for coverage, want the 4 own keys", res.Dropped.Coverage)
	}
}

// TestTwoGroups: a selection of two groups of samples (three builds of
// one, two of another that share a technique with it). What every sample
// has is the first row; what one group has is listed below it, scored by
// its coverage: coverage × goodware absence × specificity.
func TestTwoGroups(t *testing.T) {
	c := gen.Cluster(3, 6<<10, 4<<10, 9)
	var ms []Member
	for _, d := range c.Members {
		ms = append(ms, member(t, d, keyRich, keyCapa))
	}
	for _, d := range c.Other {
		ms = append(ms, member(t, d, keyCapa))
	}
	env := Env{Prevalence: prevalence, Chaff: fakeChaff{c.GoodChaff: true}}

	res, err := Run(context.Background(), ms, Options{}, env)
	if err != nil {
		t.Fatal(err)
	}
	res.Confirm(scanGood(res, c.Good))
	rows := res.Rows()
	if res.N != 5 || len(rows) == 0 {
		t.Fatalf("N %d, %d rows", res.N, len(rows))
	}
	near := func(got, want float64) bool { return math.Abs(got-want) < 1e-9 }
	// The technique string: 5 of 5, no goodware, a long string (s = 1).
	if it := &rows[0]; it.Kind != KindString || it.Text != c.TechString || it.Cover != 5 || !near(it.Score, 1) {
		t.Errorf("first row %s (score %v), want the technique string in 5 of 5 at 1.0", it.Label(), it.Score)
	}
	// The n-gram rows: one of the technique's code is in every sample.
	// Short windows of the files' own generated code that happen to
	// recur in some samples of both groups may be listed; none covers
	// them all.
	tech := false
	for i := range rows {
		it := &rows[i]
		if it.Kind != KindGram {
			continue
		}
		if matchAt(it.Pattern, c.TechCode) >= 0 {
			tech = tech || it.Cover == 5
			continue
		}
		if it.Cover == 5 {
			t.Errorf("n-gram %s covers every sample and is not from the technique's code", it.Label())
		}
	}
	if !tech {
		t.Error("no n-gram of the technique's code covers both groups")
	}
	// The capa match both groups have: 5/5 × 0.7 (no malware file
	// outside the selection has it).
	if _, it := row(rows, keyCapa); it == nil || it.Cover != 5 || !near(it.Score, 0.7) {
		t.Errorf("the capa match both groups have: %+v", it)
	}
	// The first group's own string is listed (3 of 5, s = 1: 0.6), below
	// the technique string both have.
	ti, _ := row(rows, "s:"+c.TechString)
	si, s := row(rows, "s:"+c.String)
	if s == nil || s.Cover != 3 || s.Members != 0b00111 || !near(s.Score, 0.6) || ti < 0 || ti > si {
		t.Errorf("technique string at %d, the group's string at %d (%+v)", ti, si, s)
	}
	// Its Rich hash too: 3/5 × 0.9 ÷ (1 + log2(1 + 1/3)/4), one malware
	// file outside the selection for its three members.
	if _, it := row(rows, keyRich); it == nil || it.Cover != 3 || !near(it.Score, 0.6*0.9/(1+math.Log2(1+1.0/3)/4)) {
		t.Errorf("the Rich hash one group has: %+v", it)
	}
}

// TestIncremental: a run over a changed selection reuses the extracts of
// the samples it kept and gives what a fresh run gives.
func TestIncremental(t *testing.T) {
	c := gen.Cluster(5, 4<<10, 2<<10, 3)
	var all []Member
	for _, d := range c.Members {
		all = append(all, member(t, d))
	}
	run := func(ms []Member) []string {
		res, err := Run(context.Background(), ms, Options{}, Env{})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, it := range res.Rows() {
			ids = append(ids, it.ID)
		}
		return ids
	}
	three := run(all[:3])
	five := run(all)
	if slices.Equal(three, five) {
		t.Error("adding two members changed nothing")
	}
	// The same extracts again, and fresh ones: the same rows.
	if again := run(all[:3]); !slices.Equal(three, again) {
		t.Error("the same selection gave other rows the second time")
	}
	var fresh []Member
	for _, d := range c.Members[:3] {
		fresh = append(fresh, member(t, d))
	}
	if got := run(fresh); !slices.Equal(three, got) {
		t.Error("fresh extracts of the same samples gave other rows")
	}
	// The partial string: 4 of 5 with all, 3 of 3 without the last two.
	res, _ := Run(context.Background(), all, Options{}, Env{})
	if _, it := row(res.Items, "s:"+c.Partial); it == nil || it.Cover != 4 {
		t.Errorf("the partial string over 5: %+v", it)
	}
	// Coverage: at 100%, an item one member lacks is gone.
	res, _ = Run(context.Background(), all, Options{MinCoverage: 1}, Env{})
	if i, _ := row(res.Items, "s:"+c.Partial); i >= 0 || res.Need != 5 {
		t.Errorf("at 100%% coverage the 4/5 string is listed (need %d)", res.Need)
	}
}

func TestTooFew(t *testing.T) {
	c := gen.Cluster(2, 2<<10, 1<<10, 1)
	if _, err := Run(context.Background(), []Member{member(t, c.Members[0])}, Options{}, Env{}); !errors.Is(err, ErrTooFew) {
		t.Errorf("one member: %v, want ErrTooFew", err)
	}
	// Two is enough, and a buffer that is not an object file has strings
	// and no n-grams.
	raw := append([]byte("header "), c.Members[1][0x400:]...)
	x, err := Sample(context.Background(), raw, nil)
	if err != nil || x.Grams != 0 || x.Strings == 0 {
		t.Fatalf("a raw buffer: %+v %v", x, err)
	}
	res, err := Run(context.Background(), []Member{member(t, c.Members[0]), {ID: sha256.Sum256(raw), X: x, Data: raw}}, Options{}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	if i, _ := row(res.Items, "s:"+c.String); i < 0 {
		t.Error("the shared string of a PE and a raw buffer is not listed")
	}
	for _, it := range res.Items {
		if it.Kind == KindGram {
			t.Errorf("n-gram %s with a member that has no code", it.Label())
		}
	}
}

// TestSampleDoesNotWrite: extraction and a run leave the bytes alone.
func TestSampleDoesNotWrite(t *testing.T) {
	c := gen.Cluster(2, 2<<10, 1<<10, 5)
	before := [][]byte{slices.Clone(c.Members[0]), slices.Clone(c.Members[1])}
	ms := []Member{member(t, c.Members[0]), member(t, c.Members[1])}
	if _, err := Run(context.Background(), ms, Options{}, Env{}); err != nil {
		t.Fatal(err)
	}
	for i := range before {
		if !bytes.Equal(before[i], c.Members[i]) {
			t.Errorf("member %d was written to", i)
		}
	}
}

// TestARM64: n-grams come from ARM64 code too, cut at 4-byte
// instructions, with the address fields masked.
func TestARM64(t *testing.T) {
	shared := gen.CodeARM64(512, 0xa64)
	build := func(seed uint64) []byte {
		text := append(gen.CodeARM64(2048+int(seed)*64, seed), shared...)
		return gen.ELF(gen.ELF64, gen.ARM64, gen.Section(".text", text))
	}
	a, b := build(1), build(2)
	ms := []Member{member(t, a), member(t, b)}
	if ms[0].X.Arch != "arm64" || ms[0].X.Grams == 0 {
		t.Fatalf("extract: arch %q, %d n-grams", ms[0].X.Arch, ms[0].X.Grams)
	}
	res, err := Run(context.Background(), ms, Options{}, Env{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := range res.Items {
		it := &res.Items[i]
		if it.Kind != KindGram {
			continue
		}
		n++
		for m, d := range [][]byte{a, b} {
			l, ok := res.Locate(it, m)
			if !ok || !it.Pattern.Match(d[l.Offset:]) {
				t.Errorf("%s does not match member %d", it.Label(), m)
			}
			if ok && (l.Window.Offset%4 != 0 || l.Window.Length%4 != 0) {
				t.Errorf("%s: window %+v is not whole ARM64 instructions", it.Label(), l.Window)
			}
		}
	}
	if n == 0 {
		t.Error("no n-gram shared by two ARM64 builds with 512 bytes of code in common")
	}
}

// TestHostileSections: a file whose section table names the same code
// tens of thousands of times, overlapping, costs what its bytes cost:
// each byte is normalized once.
func TestHostileSections(t *testing.T) {
	data := gen.PE(gen.PE64, gen.Section(".text", gen.CodeX64(64<<10, 3)))
	f, _ := parsers.Parse(data)
	text, ok := f.Section(".text")
	if !ok {
		t.Fatal("no .text")
	}
	honest, err := Sample(context.Background(), data, f)
	if err != nil {
		t.Fatal(err)
	}
	hostile := *f
	hostile.Sections = nil
	for i := range 50_000 {
		s := text
		s.Offset += int64(i % 4096)
		s.Size -= int64(i % 4096)
		hostile.Sections = append(hostile.Sections, s)
	}
	start := time.Now()
	x, err := Sample(context.Background(), data, &hostile)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("50,000 overlapping sections took %v", took)
	}
	if x.CodeBytes != honest.CodeBytes || len(x.code) > maxRanges {
		t.Errorf("%d code bytes in %d ranges, want the section's %d once", x.CodeBytes, len(x.code), honest.CodeBytes)
	}
	// Ranges in file order, none overlapping: maskAt finds each window.
	for i := 1; i < len(x.code); i++ {
		if x.code[i].off < x.code[i-1].off+int64(len(x.code[i-1].mask)) {
			t.Fatalf("ranges %d and %d overlap", i-1, i)
		}
	}
	for _, g := range x.grams[:min(len(x.grams), 200)] {
		if x.maskAt(int64(g.off), int(g.n)) == nil {
			t.Fatalf("no mask for the n-gram at %#x", g.off)
		}
	}
}
