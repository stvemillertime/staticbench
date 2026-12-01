package finder

import (
	"context"
	"testing"

	"staticbench/internal/evidence"
	"staticbench/testdata/gen"
)

// With the same coverage and goodware absence a string or an identity
// key is above every masked n-gram, and a header value that names
// nothing is not above a string.
func TestRankStringsAboveCode(t *testing.T) {
	const (
		keyPDB  = `feature:pe.pdb_path=E:\pjts\drift\Release\drift.pdb`
		keySize = "feature:pe.data_directories.size=71420"
		short   = "drift!" // the shortest string the finder takes
	)
	c := gen.Cluster(4, 6<<10, 4<<10, 7)
	var ms []Member
	for _, d := range c.Members {
		// The shortest string, in every member's overlay.
		ms = append(ms, member(t, append(append([]byte{}, d...), "\x00"+short+"\x00"...), keyPDB, keySize))
	}
	env := Env{Prevalence: func(_ context.Context, keys []string) (map[string]evidence.Prevalence, error) {
		out := map[string]evidence.Prevalence{}
		for _, k := range keys {
			out[k] = evidence.Prevalence{MalFiles: 4}
		}
		return out, nil
	}}
	res, err := Run(context.Background(), ms, Options{}, env)
	if err != nil {
		t.Fatal(err)
	}
	rows := res.Rows()
	firstGram, lastFullString, grams := -1, -1, 0
	for i := range rows {
		it := &rows[i]
		switch {
		case it.Kind == KindGram:
			grams++
			if firstGram < 0 {
				firstGram = i
			}
			if it.Spec > 0.95*GramWeight+1e-9 {
				t.Errorf("n-gram %s has specificity %.3f, over %.3f", it.Label(), it.Spec, 0.95*GramWeight)
			}
		case it.Kind == KindString && it.Cover == res.N:
			lastFullString = i
		}
	}
	if grams == 0 || firstGram < 0 {
		t.Fatal("no n-gram rows: code is still rule material")
	}
	if lastFullString < 0 || lastFullString > firstGram {
		t.Errorf("a string every member has is at row %d, under the first n-gram at row %d", lastFullString+1, firstGram+1)
	}
	iShort, _ := row(rows, "s:"+short)
	iPDB, _ := row(rows, keyPDB)
	iSize, sz := row(rows, keySize)
	iStr, _ := row(rows, "s:"+c.String)
	if iShort < 0 || iPDB < 0 || iSize < 0 || iStr < 0 {
		t.Fatalf("rows: short %d, pdb %d, size %d, string %d", iShort, iPDB, iSize, iStr)
	}
	if iPDB > firstGram || iShort > firstGram {
		t.Errorf("the PDB path (row %d) and the 6-character string (row %d) are not above the first n-gram (row %d)", iPDB+1, iShort+1, firstGram+1)
	}
	if iSize < iStr || iSize < iShort || iSize < iPDB || sz.Spec != GenericFeature {
		t.Errorf("a directory size (row %d, specificity %.2f) is above a string or the PDB path (rows %d, %d, %d)", iSize+1, sz.Spec, iStr+1, iShort+1, iPDB+1)
	}
}
