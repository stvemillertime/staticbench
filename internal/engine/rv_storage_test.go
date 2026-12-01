package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"fmt"
	"os"
	"testing"

	"staticbench/internal/evidence"
)

// TestRVSTOR003CacheEntriesPackedAndCompressed: a sample's cached results
// are one compressed file, not one gob file per slot. On the real home
// zstd shrinks entries 6.0x, and the 1.18 M small yara-x and hidden-pe
// files take 4.5 GiB of 4 KiB blocks for 1.05 GiB of data; one zstd pack
// per sample takes 5.6x less disk than today's files.
func TestRVSTOR003CacheEntriesPackedAndCompressed(t *testing.T) {
	c := NewResultCache(t.TempDir())
	sample := evidence.BufferID(sha256.Sum256([]byte("rv-stor-003")))
	var ev []evidence.Evidence
	for i := range 2000 {
		k, err := evidence.FeatureKey("pe.import_details.functions.name", fmt.Sprintf("Function%04d", i%300))
		if err != nil {
			t.Fatal(err)
		}
		e := evidence.New(k, "pe", fmt.Sprintf("Function%04d", i%300))
		e.Spans = []evidence.Span{{BufferID: sample, Offset: int64(i) * 16, Length: 16}}
		e.Meta = map[string]string{"path": "pe.import_details.functions.name"}
		ev = append(ev, e)
	}
	for _, slot := range []string{"features", "yara-x"} {
		if err := c.Put(ResultKey{Sample: sample, Slot: slot, Name: "x", Version: "1"}, Result{Evidence: ev}); err != nil {
			t.Fatal(err)
		}
	}
	ents, err := os.ReadDir(c.Dir(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != sample.String()+PackExt {
		t.Errorf("%d files for one sample's two slots, want one pack", len(ents))
	}
	for _, slot := range []string{"features", "yara-x"} {
		got, ok, err := c.Get(ResultKey{Sample: sample, Slot: slot, Name: "x", Version: "1"})
		if !ok || err != nil || len(got.Evidence) != len(ev) || got.Evidence[1999].Key != ev[1999].Key {
			t.Errorf("slot %s: ok %v err %v, %d evidence", slot, ok, err, len(got.Evidence))
		}
	}
	var raw bytes.Buffer
	if err := gob.NewEncoder(&raw).Encode(ev); err != nil {
		t.Fatal(err)
	}
	var disk int64
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		disk += fi.Size()
	}
	if want := int64(2*raw.Len()) / 3; disk > want {
		t.Errorf("two slots take %d bytes; uncompressed gob is %d each, want under %d in all", disk, raw.Len(), want)
	}
}

// TestCacheEntriesAreTheBuilds: what a build of staticbench cached is a
// miss for the next build, so a file opened again after a rebuild is
// parsed by the build that shows it, and that build's result replaces the
// old one.
func TestCacheEntriesAreTheBuilds(t *testing.T) {
	dir := t.TempDir()
	sample := evidence.BufferID(sha256.Sum256([]byte("cache-build")))
	key := ResultKey{Sample: sample, Slot: "features", Name: "native", Version: "1"}
	k, err := evidence.FeatureKey("pe.number_of_sections", "3")
	if err != nil {
		t.Fatal(err)
	}
	at := func(build string) *ResultCache {
		c := NewResultCache(dir)
		c.SetBuild(build)
		return c
	}
	hit := func(build string) (string, bool) {
		t.Helper()
		res, ok, err := at(build).Get(key)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return "", false
		}
		return res.Evidence[0].Value, true
	}
	if Build() == "" {
		t.Fatal("Build() is empty: the test binary has an executable")
	}
	if c := NewResultCache(dir); c.build != Build() {
		t.Fatalf("a new cache is build %q, want the running build %q", c.build, Build())
	}
	if err := at("old").Put(key, Result{Evidence: []evidence.Evidence{evidence.New(k, "pe", "old parse")}}); err != nil {
		t.Fatal(err)
	}
	if v, ok := hit("old"); !ok || v != "old parse" {
		t.Fatalf("the build that wrote the entry reads %q, %v", v, ok)
	}
	if v, ok := hit("new"); ok {
		t.Fatalf("another build replayed the old build's entry: %q", v)
	}
	if err := at("new").Put(key, Result{Evidence: []evidence.Evidence{evidence.New(k, "pe", "new parse")}}); err != nil {
		t.Fatal(err)
	}
	if v, ok := hit("new"); !ok || v != "new parse" {
		t.Fatalf("the new build reads %q, %v", v, ok)
	}
	if _, ok := hit("old"); ok {
		t.Fatal("the old build's entry was kept beside the new one")
	}
	ents, err := os.ReadDir(at("new").Dir(sample))
	if err != nil || len(ents) != 1 {
		t.Fatalf("the sample has %d cache files (%v), want its one pack", len(ents), err)
	}
}
