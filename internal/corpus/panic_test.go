package corpus

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"staticbench/internal/index"
	"staticbench/internal/inflight"
)

// TestIngestPanicIsTheFilesError: a file whose processing panics is an
// error row; the rest of the corpus is ingested, and the next ingest
// tries the file again.
func TestIngestPanicIsTheFilesError(t *testing.T) {
	e := setup(t)
	e.add(t, "goodware", index.Good, "good")
	const bad = "win11/tool-00.exe"
	processHook = func(rel string) {
		if rel == bad {
			panic("hostile sniff")
		}
	}
	t.Cleanup(func() { processHook = nil })
	st := e.ingest(t, "goodware", Options{})
	if st.Errors != 1 || !st.Finished || st.New == 0 {
		t.Fatalf("stats %+v", st)
	}
	var detail string
	if err := e.raw.QueryRow(`SELECT detail FROM source_file WHERE path = ? AND status = 'error'`, bad).Scan(&detail); err != nil || !strings.Contains(detail, "panicked: hostile sniff") {
		t.Fatalf("row detail %q, %v", detail, err)
	}
	processHook = nil
	if st := e.ingest(t, "goodware", Options{}); st.Errors != 0 || st.New+st.Known+st.Dup != 1 {
		t.Errorf("retry: %+v", st)
	}
}

// TestIngestLeftoverMarkerIsSkipped: a file an earlier ingest died on
// (its marker left by a process that is gone) is recorded skipped,
// crashed, and not processed while it is unchanged.
func TestIngestLeftoverMarkerIsSkipped(t *testing.T) {
	e := setup(t)
	e.add(t, "goodware", index.Good, "good")
	const bad = "win11/tool-00.exe"
	fi, err := os.Lstat(filepath.Join(e.m.Dir, "good", bad))
	if err != nil {
		t.Fatal(err)
	}
	dir := inflight.Dir(e.paths.Cache)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	lines := []string{"goodware", bad, strconv.FormatInt(fi.Size(), 10), strconv.FormatInt(fi.ModTime().UnixNano(), 10)}
	marker := filepath.Join(dir, "ingest-"+strconv.Itoa(1<<30)+"-0")
	if err := os.WriteFile(marker, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "ingest-"+strconv.Itoa(1<<30)+"-1")
	if err := os.WriteFile(other, []byte("malware\nx.exe\n1\n1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var ran atomic.Bool
	processHook = func(rel string) {
		if rel == bad {
			ran.Store(true)
		}
	}
	t.Cleanup(func() { processHook = nil })
	var warned []string
	e.ingest(t, "goodware", Options{Warn: func(s string) { warned = append(warned, s) }})
	if ran.Load() {
		t.Fatal("the crashed file was processed again")
	}
	if n := e.count(t, `SELECT count(*) FROM source_file WHERE path = ? AND status = 'skipped' AND detail = ?`, bad, SkipCrashed); n != 1 {
		t.Fatalf("%d crashed rows", n)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("marker left: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("another corpus's marker removed: %v", err)
	}
	if len(warned) == 0 || !strings.Contains(warned[0], "killed an earlier ingest") {
		t.Errorf("warnings %q", warned)
	}
	if m, _ := inflight.Leftover(e.paths.Cache, inflightCmd); len(m) != 1 {
		t.Errorf("leftover after the run: %+v", m)
	}
}
