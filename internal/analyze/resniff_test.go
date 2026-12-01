package analyze

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"staticbench/internal/corpus"
	"staticbench/internal/format"
	"staticbench/internal/index"
	"staticbench/testdata/gen"
)

// oldSniff makes the env's index look as an index sniffed before PDFs
// and PE machine types were known looks: a synthetic PDF ingested into
// the malware corpus and every PE row are "unknown" with no arch or bits,
// and the sniffer version stamp is gone. It returns the rows changed.
func (e *env) oldSniff(t *testing.T) int {
	t.Helper()
	pdf := gen.PDF()
	if err := os.WriteFile(filepath.Join(e.m.Dir, "mal", "doc.pdf"), pdf, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := corpus.Ingest(context.Background(), e.db, e.paths, "malware", corpus.Options{Now: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pdf)
	w := e.rw(t)
	res, err := w.Exec(`UPDATE sample SET format = 'unknown', arch = NULL, bits = NULL WHERE format = 'pe' OR sha256 = ?`, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	n, _ := res.RowsAffected()
	if _, err := w.Exec(`DELETE FROM meta WHERE k = ?`, index.SnifferVersionKey); err != nil {
		t.Fatal(err)
	}
	return int(n)
}

// rw is a second, writable handle on the test index (temp home only).
func (e *env) rw(t *testing.T) *sql.DB {
	t.Helper()
	w, err := sql.Open("sqlite3", "file:"+e.paths.Index+"?_busy_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w
}

func (e *env) meta(t *testing.T, k string) string {
	t.Helper()
	v, err := e.db.Meta(context.Background(), k)
	if errors.Is(err, index.ErrNotFound) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestResniff: a dry run counts the old → new formats and writes
// nothing; a real run, interrupted after its first batch, resumes where
// it stopped, corrects every row, drops the corrected samples' features
// runs (YARA-X's stay), and stamps the sniffer version. The next analyze
// reruns features on exactly those samples.
func TestResniff(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.writeRules(t, markerRule("SB_Alpha", "alpha"))
	e.run(t, e.opts(t, "yara-x", "features"))
	if got := e.meta(t, index.SnifferVersionKey); got != "1" {
		t.Fatalf("analyze left sniffer_version %q", got)
	}
	changed := e.oldSniff(t)
	if changed < 3 {
		t.Fatalf("only %d rows made unknown", changed)
	}
	pes := changed - 1
	// The PDF was ingested after the analyze: it has no runs yet.
	runsBefore := e.count(t, `SELECT count(*) FROM sample_engine`)
	store, err := corpus.OpenStore(e.paths.Store)
	if err != nil {
		t.Fatal(err)
	}

	ro, err := index.OpenReadOnly(ctx, e.paths.Index)
	if err != nil {
		t.Fatal(err)
	}
	dry, err := Resniff(ctx, ro, corpus.ReadStore(e.paths.Store), ResniffOptions{DryRun: true, Now: func() time.Time { return now }})
	_ = ro.Close()
	if err != nil || !dry.Finished || !dry.DryRun || dry.Changed != changed || dry.Was != 0 {
		t.Fatalf("dry run: %+v, %v", dry, err)
	}
	want := map[[2]string]int{{"unknown", "pe"}: pes, {"unknown", "pdf"}: 1}
	if len(dry.Transitions) != len(want) {
		t.Fatalf("transitions %+v, want %v", dry.Transitions, want)
	}
	for _, tr := range dry.Transitions {
		if want[[2]string{tr.From, tr.To}] != tr.N {
			t.Errorf("transition %+v, want %v", tr, want)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM sample WHERE format = 'unknown'`); n != changed {
		t.Fatalf("the dry run wrote: %d unknown rows, want %d", n, changed)
	}
	if e.meta(t, index.SnifferVersionKey) != "" || e.meta(t, index.ResniffNextKey) != "" {
		t.Fatal("the dry run wrote meta")
	}

	cctx, cancel := context.WithCancel(ctx)
	part, err := Resniff(cctx, e.db, store, ResniffOptions{BatchSize: 2, Workers: 2, Progress: func(ResniffStats) { cancel() }})
	cancel()
	if !errors.Is(err, ErrInterrupted) || part.Finished || part.Read != 2 {
		t.Fatalf("interrupted run: %+v, %v", part, err)
	}
	if got := e.meta(t, index.ResniffNextKey); got == "" {
		t.Fatal("no resume cursor")
	}
	full, err := Resniff(ctx, e.db, store, ResniffOptions{BatchSize: 2})
	if err != nil || !full.Finished || !full.Resumed || full.Read != full.Samples || part.Read+full.Read != dry.Read ||
		part.Changed+full.Changed != changed {
		t.Fatalf("resumed run: %+v after %+v, %v", full, part, err)
	}
	if n := e.count(t, `SELECT count(*) FROM sample WHERE format = 'unknown'`); n != 0 {
		t.Errorf("%d rows still unknown", n)
	}
	if n := e.count(t, `SELECT count(*) FROM sample WHERE format = 'pe' AND (arch IS NULL OR bits IS NULL)`); n != 0 {
		t.Errorf("%d PE rows without arch or bits", n)
	}
	if got := e.meta(t, index.SnifferVersionKey); got != "1" || e.meta(t, index.ResniffNextKey) != "" {
		t.Errorf("meta after the run: version %q, cursor %q", got, e.meta(t, index.ResniffNextKey))
	}
	if got, want := e.count(t, `SELECT count(*) FROM sample_engine`), runsBefore-pes; got != want {
		t.Errorf("%d runs left, want %d (each PE's features run dropped)", got, want)
	}
	if again, err := Resniff(ctx, e.db, store, ResniffOptions{}); err != nil || again.Changed != 0 || again.Resumed {
		t.Errorf("second run: %+v, %v", again, err)
	}

	st := e.run(t, e.opts(t, "yara-x", "features"))
	if st.Resniff != nil {
		t.Errorf("analyze re-sniffed a current index: %+v", st.Resniff)
	}
	if got := st.Runs["features"].Pending; got != changed {
		t.Errorf("features pending %d, want %d (the PEs and the new PDF)", got, changed)
	}
	if got := st.Runs[SlotYara].Pending; got != 1 {
		t.Errorf("yara-x pending %d, want 1 (the new PDF only)", got)
	}
}

// TestAnalyzeResniffsOldIndex: an index with no sniffer version is
// re-sniffed at the start of the next analyze, before the pass picks its
// samples, so the corrected samples are rerun in that same pass under the
// right format.
func TestAnalyzeResniffsOldIndex(t *testing.T) {
	e := setup(t)
	e.run(t, e.opts(t, "features"))
	changed := e.oldSniff(t)
	st := e.run(t, e.opts(t, "features"))
	if st.Resniff == nil || !st.Resniff.Finished || st.Resniff.Changed != changed {
		t.Fatalf("resniff %+v, want %d changed", st.Resniff, changed)
	}
	if got := st.Runs["features"].Pending; got != changed {
		t.Errorf("features pending %d, want %d", got, changed)
	}
	if st.Reformatted != 0 {
		t.Errorf("the pass reformatted %d after the re-sniff", st.Reformatted)
	}
	if got := e.meta(t, index.SnifferVersionKey); got != "1" {
		t.Errorf("sniffer_version %q", got)
	}
	if n := e.count(t, `SELECT count(*) FROM sample WHERE format = 'pdf'`); n != 1 {
		t.Errorf("%d pdf rows, want 1", n)
	}
	if st := e.run(t, e.opts(t, "features")); st.Resniff != nil || st.Analyzed != 0 {
		t.Errorf("third pass: resniff %+v, analyzed %d", st.Resniff, st.Analyzed)
	}
}

// TestAnalyzeRecordsSniff: with the version current, a sample the pass
// reads whose row says another format is run under its bytes' format,
// and its row is corrected in the pass's transaction.
func TestAnalyzeRecordsSniff(t *testing.T) {
	e := setup(t)
	e.run(t, e.opts(t, "features"))
	w := e.rw(t)
	var id int64
	if err := w.QueryRow(`SELECT id FROM sample WHERE format = 'pe' ORDER BY id LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE sample SET format = 'unknown', arch = NULL, bits = NULL WHERE id = ?`,
		`DELETE FROM sample_engine WHERE sample_id = ?`,
	} {
		if _, err := w.Exec(q, id); err != nil {
			t.Fatal(err)
		}
	}
	st := e.run(t, e.opts(t, "features"))
	if st.Resniff != nil || st.Reformatted != 1 || st.Analyzed != 1 {
		t.Fatalf("resniff %+v, reformatted %d, analyzed %d", st.Resniff, st.Reformatted, st.Analyzed)
	}
	if n := e.count(t, `SELECT count(*) FROM sample WHERE id = ? AND format = 'pe' AND arch IS NOT NULL`, id); n != 1 {
		t.Error("row not corrected")
	}
	if n := e.count(t, `SELECT count(*) FROM sample_engine WHERE sample_id = ? AND status = 'ok'`, id); n != 1 {
		t.Error("the features run was not recorded after the correction")
	}
}

// TestIngestRecordsSniff: ingesting bytes the index knows already, at a
// new path, corrects their row.
func TestIngestRecordsSniff(t *testing.T) {
	e := setup(t)
	w := e.rw(t)
	var sha []byte
	if err := w.QueryRow(`SELECT sha256 FROM sample WHERE format = 'pe' ORDER BY id LIMIT 1`).Scan(&sha); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Exec(`UPDATE sample SET format = 'unknown', arch = NULL, bits = NULL WHERE sha256 = ?`, sha); err != nil {
		t.Fatal(err)
	}
	store, err := corpus.OpenStore(e.paths.Store)
	if err != nil {
		t.Fatal(err)
	}
	var b [32]byte
	copy(b[:], sha)
	data, err := os.ReadFile(store.Path(b))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.m.Dir, "mal", "copy.bin"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := corpus.Ingest(context.Background(), e.db, e.paths, "malware", corpus.Options{Now: func() time.Time { return now }})
	if err != nil || st.Reformatted != 1 {
		t.Fatalf("ingest: reformatted %d, %v", st.Reformatted, err)
	}
	if n := e.count(t, `SELECT count(*) FROM sample WHERE sha256 = ? AND format = ?`, sha, format.PE); n != 1 {
		t.Error("row not corrected")
	}
}
