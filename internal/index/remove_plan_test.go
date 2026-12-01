package index

import (
	"strings"
	"testing"
)

// Corpus removal and M1 pivots look memberships and source files up by
// sample; without these indexes each lookup was a scan.
func TestSampleLookupsUseIndexes(t *testing.T) {
	db := openTest(t)
	for _, c := range []struct{ q, index string }{
		{`SELECT 1 FROM corpus_member o WHERE o.sample_id = 1 AND o.corpus_id <> 2`, "corpus_member_by_sample"},
		{`SELECT corpus_id FROM source_file WHERE sample_id = 1`, "source_file_by_sample"},
	} {
		rows, err := db.w.Query(`EXPLAIN QUERY PLAN ` + c.q)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		_ = rows.Close()
		if p := strings.Join(plan, "; "); !strings.Contains(p, c.index) {
			t.Errorf("%s: plan %q does not use %s", c.q, p, c.index)
		}
	}
}
