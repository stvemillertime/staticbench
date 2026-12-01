package samplediff

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"slices"
	"staticbench/internal/parsers/obj"
	"strings"
	"testing"

	"staticbench/internal/engine"
	"staticbench/internal/engine/adapters"
	"staticbench/internal/evidence"
	"staticbench/internal/parsers"
	"staticbench/testdata/gen"
)

// apply rebuilds b from a and the changes: what Bytes reports must be
// enough to turn one into the other.
func apply(t testing.TB, a, b []byte, ops []Op) []byte {
	t.Helper()
	var out []byte
	pa, pb := int64(0), int64(0)
	for i, o := range ops {
		if o.AOff < pa || o.BOff < pb || o.AOff+o.ALen > int64(len(a)) || o.BOff+o.BLen > int64(len(b)) || o.ALen < 0 || o.BLen < 0 || o.ALen+o.BLen == 0 {
			t.Fatalf("op %d %+v is out of order or out of bounds (a %d, b %d, after %d/%d)", i, o, len(a), len(b), pa, pb)
		}
		if o.AOff-pa != o.BOff-pb {
			t.Fatalf("op %d %+v: %d unchanged bytes before it in a, %d in b", i, o, o.AOff-pa, o.BOff-pb)
		}
		out = append(out, a[pa:o.AOff]...)
		out = append(out, b[o.BOff:o.BOff+o.BLen]...)
		pa, pb = o.AOff+o.ALen, o.BOff+o.BLen
		if !bytes.Equal(o.A, a[o.AOff:o.AOff+min(o.ALen, Preview)]) || !bytes.Equal(o.B, b[o.BOff:o.BOff+min(o.BLen, Preview)]) {
			t.Fatalf("op %d: previews % x / % x are not the bytes", i, o.A, o.B)
		}
	}
	return append(out, a[pa:]...)
}

func random(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // test data
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	return b
}

type span struct{ aOff, aLen, bOff, bLen int64 }

func spans(ops []Op) []span {
	out := make([]span, len(ops))
	for i, o := range ops {
		out[i] = span{o.AOff, o.ALen, o.BOff, o.BLen}
	}
	return out
}

func TestBytes(t *testing.T) {
	base := random(20_000, 1)
	flip := func(b []byte, at, n int) []byte {
		b = slices.Clone(b)
		for i := at; i < at+n; i++ {
			b[i] ^= 0x5a
		}
		return b
	}
	ins := func(b []byte, at int, add []byte) []byte { return slices.Concat(b[:at], add, b[at:]) }
	// Bytes that share no end with what is around them at 5000, so a
	// planted change is reported where it was planted.
	added := random(40, 2)
	added[0], added[39] = base[5000]^0xff, base[4999]^0xff
	for _, tc := range []struct {
		name string
		a, b []byte
		want []span
	}{
		{"equal", base, slices.Clone(base), nil},
		{"both empty", nil, nil, nil},
		{"a empty", nil, base[:10], []span{{0, 0, 0, 10}}},
		{"one byte", base, flip(base, 777, 1), []span{{777, 1, 777, 1}}},
		{"in place", base, flip(flip(flip(base, 100, 4), 9000, 8), 19_990, 10), []span{{100, 4, 100, 4}, {9000, 8, 9000, 8}, {19_990, 10, 19_990, 10}}},
		{"an operand's halves join", base, flip(flip(base, 300, 1), 303, 1), []span{{300, 4, 300, 4}}},
		{"three equal bytes part two changes", base, flip(flip(base, 300, 1), 304, 1), []span{{300, 1, 300, 1}, {304, 1, 304, 1}}},
		{"insertion", base, ins(base, 5000, added), []span{{5000, 0, 5000, 40}}},
		{"deletion", ins(base, 5000, added), base, []span{{5000, 40, 5000, 0}}},
		{"insertion, then a change", base, flip(ins(base, 5000, added), 12_040, 6), []span{{5000, 0, 5000, 40}, {12_000, 6, 12_040, 6}}},
		{"a change, an insertion, a change", base, flip(flip(ins(base, 5000, added), 12_040, 6), 64, 3), []span{{64, 3, 64, 3}, {5000, 0, 5000, 40}, {12_000, 6, 12_040, 6}}},
		{"nothing in common", base[:4000], random(5000, 9), []span{{0, 4000, 0, 5000}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a0, b0 := slices.Clone(tc.a), slices.Clone(tc.b)
			ops, capped := Bytes(tc.a, tc.b)
			if capped {
				t.Error("capped")
			}
			if !bytes.Equal(tc.a, a0) || !bytes.Equal(tc.b, b0) {
				t.Fatal("an input was written to")
			}
			if got := apply(t, tc.a, tc.b, ops); !bytes.Equal(got, tc.b) {
				t.Fatal("the changes do not turn a into b")
			}
			if got := spans(ops); !slices.Equal(got, tc.want) {
				t.Errorf("changes %v, want %v", got, tc.want)
			}
		})
	}
}

// TestBytesMoved: a section whose code moved is not reported as changed
// from the insertion to the end.
func TestBytesMoved(t *testing.T) {
	a := gen.CodeX64(256<<10, 3)
	b := slices.Concat(a[:1000], random(333, 4), a[1000:90_000], a[90_500:])
	ops, capped := Bytes(a, b)
	if got := apply(t, a, b, ops); !bytes.Equal(got, b) || capped {
		t.Fatalf("the changes do not turn a into b (capped %v)", capped)
	}
	var na, nb int64
	for _, o := range ops {
		na += o.ALen
		nb += o.BLen
	}
	// 500 bytes left a and 333 joined b; generated code repeats itself,
	// so an end of a change may sit a little off where it was made.
	if na < 500 || na > 700 || nb < 333 || nb > 533 || len(ops) > 8 {
		t.Errorf("%d changes of %d bytes of a and %d of b, want about 500 removed and 333 added", len(ops), na, nb)
	}
}

// TestBytesLimits: more changes than MaxOps fold into the last, and the
// answer still rebuilds b.
func TestBytesLimits(t *testing.T) {
	a := random(64*(MaxOps+50), 5)
	b := slices.Clone(a)
	for i := 0; i < len(b); i += 64 {
		b[i] ^= 1
	}
	ops, capped := Bytes(a, b)
	if !capped || len(ops) != MaxOps {
		t.Fatalf("%d changes, capped %v; want %d and capped", len(ops), capped, MaxOps)
	}
	if got := apply(t, a, b, ops); !bytes.Equal(got, b) {
		t.Fatal("the capped changes do not turn a into b")
	}
}

// TestBytesRepetitive: input that is one block over and over has no
// block that occurs once, and costs no more for it.
func TestBytesRepetitive(t *testing.T) {
	a := bytes.Repeat([]byte("0123456789abcdef"), 1<<14)
	b := slices.Concat([]byte("xyz"), a[:100_000], []byte("!!"), a[100_000:])
	ops, _ := Bytes(a, b)
	if got := apply(t, a, b, ops); !bytes.Equal(got, b) {
		t.Fatal("the changes do not turn a into b")
	}
}

func input(t testing.TB, data []byte) Input {
	t.Helper()
	in := Input{ID: sha256.Sum256(data), Data: data}
	in.File, _ = parsers.Parse(data)
	buf := &evidence.Buffer{ID: in.ID, Data: data, Size: int64(len(data))}
	res, err := engine.Run(context.Background(), adapters.NewFeatures(nil, adapters.FeatureOptions{}), nil, buf, engine.Hints{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range res.Evidence {
		if e.Kind == evidence.KindFeature {
			in.Keys = append(in.Keys, e.Key)
		}
	}
	return in
}

func section(t *testing.T, r *Result, name string) *Section {
	t.Helper()
	for i := range r.Sections {
		if r.Sections[i].Name == name {
			return &r.Sections[i]
		}
	}
	t.Fatalf("no section %s in %v", name, sectionNames(r))
	return nil
}

func sectionNames(r *Result) []string {
	var out []string
	for _, s := range r.Sections {
		out = append(out, fmt.Sprintf("%s/%s:%s", s.Name, s.NameB, s.Where))
	}
	return out
}

func row(r *Result, g Group, text string) *Row {
	for i := range r.Rows {
		if r.Rows[i].Group == g && r.Rows[i].Text == text {
			return &r.Rows[i]
		}
	}
	return nil
}

// TestRunBuilds: the two builds of gen.Builds, through the real parser
// and features engine.
func TestRunBuilds(t *testing.T) {
	c := gen.Builds(11)
	a, b := input(t, c.A), input(t, c.B)
	a0, b0 := slices.Clone(c.A), slices.Clone(c.B)
	r, err := Run(context.Background(), a, b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.A, a0) || !bytes.Equal(c.B, b0) {
		t.Fatal("a sample was written to")
	}
	if r.A != a.ID || r.B != b.ID || r.TLSH < 0 || r.TLSH > NearTLSH {
		t.Errorf("result for %v / %v, whole-file TLSH distance %d", r.A, r.B, r.TLSH)
	}

	// --- sections ---
	text := section(t, r, ".text")
	sa, _ := c.LayA.Section(".text")
	sb, _ := c.LayB.Section(".text")
	var want []span
	for _, ch := range c.TextChanges {
		want = append(want, span{sa.Offset + int64(ch[0]), int64(ch[1]), sb.Offset + int64(ch[0]), int64(ch[1])})
	}
	if text.Where != Changed || text.By != "name" || !slices.Equal(spans(text.Ops), want) || text.BytesA != 28 || text.BytesB != 28 || text.Capped {
		t.Errorf(".text: %s by %s, changes %v (want %v), %d/%d bytes", text.Where, text.By, spans(text.Ops), want, text.BytesA, text.BytesB)
	}
	if text.Dist < 0 || text.Dist > 30 {
		t.Errorf(".text: TLSH distance %d between two builds with 28 bytes changed", text.Dist)
	}
	if !slices.Contains(a.Keys, text.KeyA) || !slices.Contains(b.Keys, text.KeyB) || text.KeyA == text.KeyB {
		t.Errorf(".text: keys %q / %q are not the samples' section sha256 features", text.KeyA, text.KeyB)
	}
	data := section(t, r, ".data")
	da, _ := c.LayA.Section(".data")
	db, _ := c.LayB.Section(".data")
	at, n := int64(c.DataInsertAt), int64(c.DataInsertLen)
	want = []span{{da.Offset + at, 0, db.Offset + at, n},
		{da.Offset + int64(c.DataChange[0]), int64(c.DataChange[1]), db.Offset + int64(c.DataChange[0]) + n, int64(c.DataChange[1])}}
	// The section's raw size is the same in both (it is padded to the
	// file alignment), so B's forty added bytes cost it forty bytes of
	// padding at its end: a third change, in the zeros past A's data.
	if got := spans(data.Ops); data.Where != Changed || len(got) != 3 || !slices.Equal(got[:2], want) ||
		got[2].aOff < da.Offset+da.Size || got[2].aLen != n || got[2].bLen != 0 {
		t.Errorf(".data: %s, changes %v, want the insertion, the change after it %v and the padding B lost", data.Where, got, want)
	}
	if s := section(t, r, c.Same); s.Where != Both || s.By != "name" || s.Dist != 0 || len(s.Ops) != 0 || s.KeyA != s.KeyB {
		t.Errorf("%s: %+v, want both by name", c.Same, s)
	}
	if s := section(t, r, c.RenamedA); s.Where != Both || s.By != "sha256" || s.NameB != c.RenamedB {
		t.Errorf("%s: %s by %s as %q, want both by sha256 as %s", c.RenamedA, s.Where, s.By, s.NameB, c.RenamedB)
	}
	if s := section(t, r, c.DriftA); s.Where != Changed || s.By != "tlsh" || s.NameB != c.DriftB || s.Dist <= 0 || s.Dist > NearTLSH || len(s.Ops) == 0 {
		t.Errorf("%s: %s by %s as %q at distance %d with %d changes, want changed by tlsh as %s", c.DriftA, s.Where, s.By, s.NameB, s.Dist, len(s.Ops), c.DriftB)
	}
	if s := section(t, r, c.LoneA); s.Where != OnlyA || s.B.Length != 0 || s.KeyA == "" {
		t.Errorf("%s: %+v, want A only", c.LoneA, s)
	}
	if s := section(t, r, c.LoneB); s.Where != OnlyB || s.A.Length != 0 || s.KeyB == "" {
		t.Errorf("%s: %+v, want B only", c.LoneB, s)
	}
	// Every change of every pair is in its two sections and rebuilds B's.
	for _, s := range r.Sections {
		if s.Where != Changed {
			continue
		}
		rel := make([]Op, len(s.Ops))
		for i, o := range s.Ops {
			o.AOff -= s.A.Offset
			o.BOff -= s.B.Offset
			rel[i] = o
		}
		x, y := c.A[s.A.Offset:s.A.End()], c.B[s.B.Offset:s.B.End()]
		if got := apply(t, x, y, rel); !bytes.Equal(got, y) {
			t.Errorf("%s: the changes do not turn A's section into B's", s.Name)
		}
	}

	// --- values ---
	imp := row(r, GroupValue, "pe.imphash")
	if imp == nil || imp.Where != Changed || imp.ValA == imp.ValB || len(imp.ValA) != 32 || len(imp.ValB) != 32 ||
		imp.Key != "feature:pe.imphash="+imp.ValA || imp.KeyB != "feature:pe.imphash="+imp.ValB {
		t.Fatalf("the imphash row: %+v", imp)
	}
	if !slices.Contains(a.Keys, imp.Key) || !slices.Contains(b.Keys, imp.KeyB) {
		t.Error("the imphash row's keys are not the samples'")
	}
	for i := range r.Rows {
		x := &r.Rows[i]
		if x.Group == GroupValue && (x.Where != Changed || x.ValA == x.ValB || x.Key == "" || x.KeyB == "") {
			t.Errorf("value row %+v", x)
		}
		if strings.Contains(x.Text, ".sections.sha256") || strings.Contains(x.Text, ".sections.tlsh") || strings.Contains(x.Text, ".sections.md5") {
			t.Errorf("row %q repeats what the aligned sections say", x.Text)
		}
	}
	// The Rich header did not change: its hash is a row both have.
	if x := row(r, GroupFeature, "sb.pe.rich.hash = "+strings.TrimPrefix(keyWith(t, a.Keys, "feature:sb.pe.rich.hash="), "feature:sb.pe.rich.hash=")); x == nil || x.Where != Both {
		t.Errorf("the Rich hash: %+v, want a row both have", x)
	}

	// --- sets ---
	for _, tc := range []struct {
		g     Group
		text  string
		where Where
	}{
		{GroupImport, "pe.imports = " + c.ImportBoth, Both},
		{GroupImport, "pe.imports = " + c.ImportA, OnlyA},
		{GroupImport, "pe.imports = " + c.ImportB, OnlyB},
		{GroupExport, "pe.export_details.name = " + c.ExportBoth, Both},
		{GroupExport, "pe.export_details.name = " + c.ExportB, OnlyB},
		{GroupString, c.Kept, Both},
		{GroupString, c.KeptWide, Both},
		{GroupString, c.OnlyA, OnlyA},
		{GroupString, c.OnlyB, OnlyB},
		{GroupFeature, "pe.sections.name = " + c.RenamedA, OnlyA},
		{GroupFeature, "pe.sections.name = " + c.RenamedB, OnlyB},
		{GroupFeature, "pe.sections.name = .text", Both},
	} {
		if x := row(r, tc.g, tc.text); x == nil || x.Where != tc.where {
			t.Errorf("%s %q: %+v, want %s", tc.g, tc.text, x, tc.where)
		}
	}
	if x := row(r, GroupString, c.KeptWide); x == nil || x.Enc != "wide" || x.AOff < 0 || x.BOff < 0 ||
		!bytes.Equal(c.A[x.AOff:x.AOff+x.ALen], c.B[x.BOff:x.BOff+x.BLen]) {
		t.Errorf("the wide string both have: %+v", x)
	}
	if x := row(r, GroupString, c.OnlyA); x == nil || x.BOff != -1 || string(c.A[x.AOff:x.AOff+x.ALen]) != c.OnlyA {
		t.Errorf("A's own string: %+v", x)
	}
	// Resources: one the same, one changed.
	var same, changed *Row
	for i := range r.Rows {
		x := &r.Rows[i]
		if x.Group != GroupResource || !strings.HasPrefix(x.Text, "data ") {
			continue
		}
		switch {
		case strings.Contains(x.Text, c.ResSame):
			same = x
		case strings.Contains(x.Text, c.ResChanged):
			changed = x
		}
	}
	if same == nil || same.Where != Both || same.ALen != 300 || same.BLen != 300 {
		t.Errorf("the resource both have: %+v", same)
	}
	if changed == nil || changed.Where != Changed || changed.ValA == changed.ValB || changed.AOff < 0 || changed.BOff < 0 {
		t.Errorf("the changed resource: %+v", changed)
	}

	// --- order and counts ---
	if !slices.IsSortedFunc(r.Rows, func(x, y Row) int {
		if x.Group != y.Group {
			return int(x.Group) - int(y.Group)
		}
		return whereOrder[x.Where] - whereOrder[y.Where]
	}) {
		t.Error("rows are not grouped, changed first and both last")
	}
	var cnt [NumWhere]int
	for _, x := range r.Rows {
		cnt[x.Where]++
	}
	for _, s := range r.Sections {
		cnt[s.Where]++
	}
	if cnt != r.Count || cnt[OnlyA] == 0 || cnt[OnlyB] == 0 || cnt[Both] == 0 || cnt[Changed] == 0 {
		t.Errorf("counts %v, rows and sections %v", r.Count, cnt)
	}
	keys := r.AllKeys()
	if !slices.IsSorted(keys) || !slices.Contains(keys, imp.Key) || !slices.Contains(keys, imp.KeyB) || !slices.Contains(keys, text.KeyB) {
		t.Error("AllKeys lacks a row's or a section's key")
	}

	// The same sample twice: nothing is only one side's.
	r, err = Run(context.Background(), a, a)
	if err != nil {
		t.Fatal(err)
	}
	if r.Count[OnlyA]+r.Count[OnlyB]+r.Count[Changed] != 0 || r.Count[Both] == 0 || r.TLSH != 0 {
		t.Errorf("a sample against itself: counts %v, distance %d", r.Count, r.TLSH)
	}
}

func keyWith(t *testing.T, keys []string, prefix string) string {
	t.Helper()
	for _, k := range keys {
		if strings.HasPrefix(k, prefix) {
			return k
		}
	}
	t.Fatalf("no key %s…", prefix)
	return ""
}

// TestRunNoSections: two buffers that are no object file diff as
// strings and keys alone.
func TestRunNoSections(t *testing.T) {
	a := []byte("\x00\x01common string here\x00only in the first\x00")
	b := []byte("\x00\x02only in the second\x00\x00common string here\x00")
	r, err := Run(context.Background(), Input{Data: a, Keys: []string{"capa:write file", "yara:prod/R_One", "not a key"}},
		Input{Data: b, Keys: []string{"capa:write file", "capa:read file"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sections) != 0 {
		t.Errorf("sections %v", sectionNames(r))
	}
	for _, tc := range []struct {
		g     Group
		text  string
		where Where
	}{
		{GroupString, "common string here", Both}, {GroupString, "only in the first", OnlyA}, {GroupString, "only in the second", OnlyB},
		{GroupCapa, "write file", Both}, {GroupCapa, "read file", OnlyB}, {GroupRule, "prod/R_One", OnlyA},
	} {
		if x := row(r, tc.g, tc.text); x == nil || x.Where != tc.where {
			t.Errorf("%s %q: %+v, want %s", tc.g, tc.text, x, tc.where)
		}
	}
	if len(r.Rows) != 6 {
		t.Errorf("%d rows, want 6", len(r.Rows))
	}
}

// TestRunCancelled: a cancelled context stops the run.
func TestRunCancelled(t *testing.T) {
	c := gen.Builds(11)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, input(t, c.A), input(t, c.B)); err == nil {
		t.Error("a cancelled run returned a result")
	}
}

// TestRunMalformed: section tables that lie do not take the diff out of
// the buffers.
func TestRunMalformed(t *testing.T) {
	good := gen.Builds(11)
	peer := input(t, good.B)
	for _, v := range gen.Malformed() {
		in := Input{Data: v.Data}
		in.File, _ = parsers.Parse(v.Data)
		r, err := Run(context.Background(), in, peer)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		check(t, r, v.Data, good.B)
	}
}

// check holds a result to its two buffers: every section, change and
// located row inside them, and every changed pair's changes enough to
// rebuild B's section from A's.
func check(t testing.TB, r *Result, a, b []byte) {
	t.Helper()
	in := func(off, n int64, data []byte) bool { return off >= 0 && n >= 0 && off+n <= int64(len(data)) }
	for _, s := range r.Sections {
		if !in(s.A.Offset, s.A.Length, a) || !in(s.B.Offset, s.B.Length, b) {
			t.Fatalf("section %s at %+v / %+v is outside the files (%d, %d bytes)", s.Name, s.A, s.B, len(a), len(b))
		}
		if s.Where != Changed {
			if len(s.Ops) != 0 {
				t.Fatalf("section %s is %s and has changes", s.Name, s.Where)
			}
			continue
		}
		rel := make([]Op, len(s.Ops))
		for i, o := range s.Ops {
			o.AOff -= s.A.Offset
			o.BOff -= s.B.Offset
			rel[i] = o
		}
		x, y := a[s.A.Offset:s.A.End()], b[s.B.Offset:s.B.End()]
		if got := apply(t, x, y, rel); !bytes.Equal(got, y) {
			t.Fatalf("section %s: the changes do not turn A's bytes into B's", s.Name)
		}
		// The functions and their changes are inside their sections.
		within := func(r obj.Range, of obj.Range) bool {
			return r.Length == 0 || r.Offset >= of.Offset && r.End() <= of.End()
		}
		for _, f := range s.Funcs {
			if !within(f.A, s.A) || !within(f.B, s.B) || f.Where == Changed && len(f.Hunks) == 0 {
				t.Fatalf("section %s: function %s (%s) at A %+v B %+v with %d changes", s.Name, f.Name, f.Where, f.A, f.B, len(f.Hunks))
			}
			for _, h := range f.Hunks {
				if !within(obj.Range{Offset: h.AOff, Length: h.ALen}, s.A) || !within(obj.Range{Offset: h.BOff, Length: h.BLen}, s.B) {
					t.Fatalf("section %s: function %s has a change outside the section: %+v", s.Name, f.Name, h)
				}
			}
		}
	}
	for _, x := range r.Rows {
		if x.AOff >= 0 && !in(x.AOff, x.ALen, a) || x.BOff >= 0 && !in(x.BOff, x.BLen, b) {
			t.Fatalf("row %q at %d+%d / %d+%d is outside the files", x.Text, x.AOff, x.ALen, x.BOff, x.BLen)
		}
		if (x.Where == OnlyA && x.BOff >= 0) || (x.Where == OnlyB && x.AOff >= 0) {
			t.Fatalf("row %q is %s and located in the other sample", x.Text, x.Where)
		}
	}
}
