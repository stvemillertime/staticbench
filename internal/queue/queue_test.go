package queue

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"staticbench/internal/buffer"
	"staticbench/internal/evidence"
	"staticbench/internal/index"
	"staticbench/internal/queue/qrow"
	"staticbench/internal/queue/queuetest"
	"staticbench/internal/triage"
)

func runner(t *testing.T, look queuetest.Lookup) *triage.Runner {
	t.Helper()
	r := triage.New(context.Background(), triage.Engines{Router: queuetest.Router(t), Lookup: look})
	t.Cleanup(r.Close)
	return r
}

func collect(t *testing.T, ctx context.Context, r *triage.Runner, idx Index, root string, opt Options) ([]Batch, map[string]qrow.Row, error) {
	t.Helper()
	var batches []Batch
	rows := map[string]qrow.Row{}
	err := Run(ctx, r, idx, root, opt, func(b Batch) {
		batches = append(batches, b)
		for _, row := range b.Rows {
			if _, dup := rows[row.Rel]; dup {
				t.Errorf("%s sent twice", row.Rel)
			}
			rows[row.Rel] = row
		}
	})
	return batches, rows, err
}

// TestRun: every file of the folder is a row, in batches, the last one
// Walked; a triaged file has its format, its prod hits (the most specific
// first, another set's left out), its rarest evidence and new or known;
// an empty file, a file over MaxSize, a pipe, a link to a folder, a
// link to a file, a broken link and a file that cannot be read are rows
// with a reason and nothing is opened for them; nothing hangs.
func TestRun(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads locked.bin")
	}
	dir := t.TempDir()
	queuetest.Folder(t, dir, 30)
	look := queuetest.Lookup{
		"yara:prod/Alpha": {MalFiles: 40, MalTotal: 100, GoodTotal: 100},
		"yara:prod/Beta":  {MalFiles: 3, GoodFiles: 0, MalTotal: 100, GoodTotal: 100},
		"yara:lab/Gamma":  {MalFiles: 2, GoodFiles: 1, MalTotal: 100, GoodTotal: 100},
		// own=7 is on one other malware file; shared is common in goodware.
		"feature:test.own=7":    {MalFiles: 1, MalTotal: 100, GoodTotal: 100},
		"feature:test.own=3":    {MalFiles: 1, MalTotal: 100, GoodTotal: 100},
		"feature:test.shared=1": {MalFiles: 50, GoodFiles: 20, MalTotal: 100, GoodTotal: 100},
	}
	r := runner(t, look)
	known := data(t, filepath.Join(dir, "f0003.bin"))
	idx := &queuetest.Index{Known: map[evidence.BufferID]index.KnownSample{known: {Mal: true, Corpora: []string{"malware"}}}}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	batches, rows, err := collect(t, ctx, r, idx, dir, Options{Workers: 3, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	last := batches[len(batches)-1]
	if !last.Walked || last.Truncated || last.Sent != len(rows) || last.Found != len(rows) {
		t.Fatalf("last batch %+v, %d rows", last, len(rows))
	}
	if want := 30 + len(queuetest.Odd); len(rows) != want {
		t.Fatalf("%d rows, want %d: %v", len(rows), want, keys(rows))
	}
	for name, why := range queuetest.Odd {
		row := rows[name]
		if why == "" {
			if row.State != qrow.Done {
				t.Errorf("%s: %+v", name, row)
			}
			continue
		}
		if row.State == qrow.Done || !strings.Contains(row.Reason, why) || row.SHA256 != (evidence.BufferID{}) {
			t.Errorf("%s: state %v reason %q", name, row.State, row.Reason)
		}
	}
	if m := rows["to-file.lnk"].Mode; m != "link" {
		t.Errorf("link mode %q", m)
	}
	if m := rows["pipe"].Mode; m != "named pipe" {
		t.Errorf("pipe mode %q", m)
	}

	f0 := rows["f0000.bin"]
	if f0.State != qrow.Done || f0.Size == 0 || f0.SHA256 == (evidence.BufferID{}) {
		t.Errorf("f0000: %+v", f0)
	}
	if f0.HitCount != 2 || f0.Hits[0].Rule != "Beta" || f0.Hits[1].Rule != "Alpha" {
		t.Errorf("hits %+v (%d)", f0.Hits, f0.HitCount) // Beta: 3 malware files, Alpha 40; lab/Gamma is not prod
	}
	if f0.Rare == nil || f0.Rare.Key != "yara:prod/Beta" || f0.Rare.Label != "prod/Beta" || f0.RareShared != nil {
		t.Errorf("rare %+v", f0.Rare) // own=0 is on no file: it links to nothing; Gamma is in goodware
	}
	if f5 := rows["f0005.bin"]; f5.HitCount != 1 || f5.Hits[0].Rule != "Beta" {
		t.Errorf("f0005 hits %+v", f5.Hits)
	}
	f7 := rows["f0007.bin"]
	if f7.HitCount != 0 || f7.Rare == nil || f7.Rare.Key != "feature:test.own=7" || f7.Rare.Prev.MalFiles != 1 {
		t.Errorf("f0007: %+v rare %+v", f7, f7.Rare)
	}
	if f1 := rows["f0001.bin"]; f1.Rare != nil {
		t.Errorf("f0001 rare %+v", f1.Rare) // its own key is on no other file, shared is in goodware
	}
	// f0003 is in the index: own=3's one malware file is itself, so its
	// rarest is Alpha (40).
	if f3 := rows["f0003.bin"]; f3.Rare == nil || f3.Rare.Key != "yara:prod/Alpha" {
		t.Errorf("f0003 rare %+v", f3.Rare)
	}
	if k := rows["f0003.bin"]; k.Known != qrow.InIndex || k.KnownText() != "mal" || !slices.Equal(k.Corpora, []string{"malware"}) {
		t.Errorf("known: %+v", k)
	}
	if k := rows["f0004.bin"]; k.Known != qrow.New || k.KnownText() != "new" {
		t.Errorf("new: %+v", k)
	}
	if k := rows["pipe"]; k.KnownText() != "—" {
		t.Errorf("pipe known %q", k.KnownText())
	}
	if rows["sub/deep/hit.exe"].Hits[0].Rule != "Alpha" {
		t.Errorf("deep: %+v", rows["sub/deep/hit.exe"])
	}
	// Seq is the walk's name order.
	if rows["broken.lnk"].Seq > rows["f0000.bin"].Seq {
		t.Errorf("seq: broken %d, f0000 %d", rows["broken.lnk"].Seq, rows["f0000.bin"].Seq)
	}
	if idx.Calls > len(batches) {
		t.Errorf("%d index queries for %d batches", idx.Calls, len(batches))
	}
}

func data(t *testing.T, p string) evidence.BufferID {
	t.Helper()
	b, err := buffer.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	return b.ID
}

func keys(m map[string]qrow.Row) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TestRunCapAndCancel: MaxFiles stops the walk and the last batch says
// so; a cancel ends the run promptly with the context's error; a root
// that is a file, or missing, is an error; no index is "not known".
func TestRunCapAndCancel(t *testing.T) {
	dir := t.TempDir()
	for i := range 40 {
		if err := os.WriteFile(filepath.Join(dir, "f"+string(rune('A'+i%26))+string(rune('a'+i/26))), queuetest.File(i), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := runner(t, nil)
	batches, rows, err := collect(t, context.Background(), r, nil, dir, Options{MaxFiles: 10, Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	if last := batches[len(batches)-1]; len(rows) != 10 || !last.Truncated || last.Found != 10 {
		t.Fatalf("%d rows, last %+v", len(rows), last)
	}
	for _, row := range rows {
		if row.Known != qrow.NoIndex || row.KnownText() != "—" {
			t.Errorf("no index: %+v", row)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	start := time.Now()
	err = Run(ctx, r, nil, dir, Options{Workers: 1, Every: time.Millisecond}, func(b Batch) {
		n += len(b.Rows)
		cancel()
	})
	if err == nil || time.Since(start) > 5*time.Second || n == 0 {
		t.Fatalf("cancelled: err %v after %v, %d rows", err, time.Since(start), n)
	}

	if err := Run(context.Background(), r, nil, filepath.Join(dir, "fAa"), Options{}, func(Batch) {}); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Errorf("a file as root: %v", err)
	}
	if err := Run(context.Background(), r, nil, filepath.Join(dir, "nope"), Options{}, func(Batch) {}); err == nil {
		t.Error("a missing root")
	}
}

// TestRunUnreadableFolder: a folder that cannot be listed is a row that
// says so, and the walk goes on past it.
func TestRunUnreadableFolder(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root lists it")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "shut"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shut", "x"), queuetest.File(1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "z.bin"), queuetest.File(2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "shut"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "shut"), 0o750) })
	_, rows, err := collect(t, context.Background(), runner(t, nil), nil, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if s := rows["shut/"]; s.State != qrow.Failed || !strings.Contains(s.Reason, "folder not readable") || s.Rel != "shut/" {
		t.Errorf("shut: %+v (%v)", s, keys(rows))
	}
	if rows["z.bin"].State != qrow.Done {
		t.Errorf("z.bin: %+v", rows["z.bin"])
	}
}

// TestRunUnderATinyMemBudget: a budget no file fits runs them one at a
// time and still triages every one (the gate never stops a run), and a
// cancel ends a run whose workers wait at the gate.
func TestRunUnderATinyMemBudget(t *testing.T) {
	dir := t.TempDir()
	queuetest.Folder(t, dir, 12)
	r := runner(t, queuetest.Lookup{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, rows, err := collect(t, ctx, r, nil, dir, Options{Workers: 4, MaxSize: 1 << 20, MemBudget: 1})
	if err != nil {
		t.Fatal(err)
	}
	done := 0
	for _, row := range rows {
		if row.State == qrow.Done {
			done++
		}
	}
	if done < 12 {
		t.Fatalf("%d of the 12 files triaged under a 1-byte budget", done)
	}

	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if _, _, err := collect(t, cctx, r, nil, dir, Options{Workers: 4, MaxSize: 1 << 20, MemBudget: 1}); err == nil {
		t.Error("a cancelled run returned no error")
	}
}
