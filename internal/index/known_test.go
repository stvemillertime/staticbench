package index

import (
	"crypto/sha256"
	"reflect"
	"testing"

	"staticbench/internal/evidence"
)

// TestKnownSamples: a hash is known with its corpora and sides; one in
// two corpora is both; a reference with no corpus is "indexed"; one the
// index lacks is absent; more hashes than one query takes are all
// answered.
func TestKnownSamples(t *testing.T) {
	db := openTest(t)
	sum := func(s string) evidence.BufferID { return sha256.Sum256([]byte(s)) }
	write(t, db, func(tx *Tx) error {
		mal, err := tx.AddCorpus(ctx, Corpus{Name: "malware", Polarity: Mal, Root: "/mal"})
		if err != nil {
			return err
		}
		good, err := tx.AddCorpus(ctx, Corpus{Name: "goodware", Polarity: Good, Root: "/good"})
		if err != nil {
			return err
		}
		opened, err := tx.AddCorpus(ctx, Corpus{Name: "opened", Polarity: Unknown, Root: "/"})
		if err != nil {
			return err
		}
		for _, f := range []struct {
			name string
			in   []int64
		}{{"m", []int64{mal}}, {"both", []int64{mal, good}}, {"o", []int64{opened}}, {"ref", nil}} {
			id, _, err := tx.InsertSample(ctx, Sample{SHA256: sum(f.name), Size: 1, IngestedGen: 1})
			if err != nil {
				return err
			}
			for _, c := range f.in {
				if err := tx.AddMember(ctx, c, id, f.name, ""); err != nil {
					return err
				}
			}
		}
		return nil
	})
	shas := []evidence.BufferID{sum("m"), sum("both"), sum("o"), sum("ref"), sum("nope")}
	for i := range knownChunk + 3 { // past one query's worth
		shas = append(shas, sum(string(rune(0x1000+i))))
	}
	got, err := db.KnownSamples(ctx, shas)
	if err != nil {
		t.Fatal(err)
	}
	want := map[evidence.BufferID]KnownSample{
		sum("m"):    {Mal: true, Corpora: []string{"malware"}},
		sum("both"): {Mal: true, Good: true, Corpora: []string{"goodware", "malware"}},
		sum("o"):    {Corpora: []string{"opened"}},
		sum("ref"):  {},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	for id, w := range map[evidence.BufferID]string{sum("m"): "mal", sum("both"): "mal+good", sum("o"): "opened", sum("ref"): "indexed"} {
		if p := got[id].Polarity(); p != w {
			t.Errorf("%x: %q, want %q", id[:4], p, w)
		}
	}
}
