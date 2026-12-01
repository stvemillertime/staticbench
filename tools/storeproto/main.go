// Command storeproto is the storage review's prototype bench.
// It runs only against copies of a home's files and refuses any path
// inside the live home ($STATICBENCH_HOME or ~/.staticbench). It never reads
// a sample's bytes.
//
//	storeproto pick   -db COPY -out picks.json          choose real keys for the budgets
//	storeproto budget -db COPY -picks picks.json [-lean] time prevalence and pivot
//	storeproto lean   -db CLONE -counts scratch.db       rewrite a clone into the lean schema
//	storeproto cache  -dir CACHECOPY                      time and size cache formats
//	storeproto chaff  -dir CHAFFCOPY                      time opening the chaff filter
//	storeproto fsync  -dir SCRATCH                        time a write with and without sync
//
// The lean schema is, in short:
// evidence_key keeps its small integer ids but loses UNIQUE(key), whose
// text index is replaced by key_hash(h, id), a 64-bit hash of the key text
// checked against the text on every lookup; and a feature key carried by
// exactly one sample is not a key at all but a row of lone(h128,
// sample_id), which still answers prevalence (1 file) and a pivot (that
// sample), and is promoted to a key when a second sample carries it.
package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-sqlite3"

	"staticbench/internal/evidence"
	"staticbench/internal/index"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: storeproto pick|budget|lean|cache|chaff ...")
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "pick":
		err = pickCmd(args)
	case "budget":
		err = budgetCmd(args)
	case "lean":
		err = leanCmd(args)
	case "cache":
		err = cacheCmd(args)
	case "chaff":
		err = chaffCmd(args)
	case "fsync":
		err = fsyncCmd(args)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "storeproto:", err)
		os.Exit(1)
	}
}

// notLive refuses a path inside the live home.
func notLive(p string) error {
	abs, err := filepath.Abs(p)
	if err != nil {
		return err
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	homes := []string{filepath.Join(os.Getenv("HOME"), ".staticbench")}
	if h := os.Getenv("STATICBENCH_HOME"); h != "" {
		homes = append(homes, h)
	}
	for _, h := range homes {
		if r, err := filepath.EvalSymlinks(h); err == nil {
			h = r
		}
		if abs == h || strings.HasPrefix(abs, h+string(filepath.Separator)) {
			return fmt.Errorf("%s is inside the live home %s: work on a copy", p, h)
		}
	}
	return nil
}

// h64 is the key_hash of a key's text: the first 8 bytes of its sha256.
func h64(key string) int64 {
	s := sha256.Sum256([]byte(key))
	return int64(binary.BigEndian.Uint64(s[:8])) //nolint:gosec // the bits as SQLite's signed integer
}

// h128 is lone's hash of a key's text: the first 16 bytes of its sha256.
func h128(key string) []byte {
	s := sha256.Sum256([]byte(key))
	return s[:16]
}

var registered bool

// openRaw opens a SQLite file with the h64 and h128 functions registered.
func openRaw(path string, ro bool) (*sql.DB, error) {
	if !registered {
		sql.Register("sqlite3_proto", &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
			if err := c.RegisterFunc("h64", h64, true); err != nil {
				return err
			}
			return c.RegisterFunc("h128", h128, true)
		}})
		registered = true
	}
	q := "?_busy_timeout=5000"
	if ro {
		q += "&mode=ro"
	}
	db, err := sql.Open("sqlite3_proto", "file:"+path+q)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, db.Ping()
}

// picks are the real keys the budgets are timed on, chosen once from the
// copy so the current and lean schemas answer the same questions.
type picks struct {
	// Prevalence sets: each sample's own keys, at most 2,000, as an open
	// of that sample asks them.
	Prevalence [][]string `json:"prevalence"`
	// Pivot keys carried by about 500 samples (the budget's list).
	Pivot500 []string `json:"pivot500"`
	// The keys carried by the most samples (a pivot's worst case: the
	// count runs over every posting, the list stops at 1,000).
	PivotHuge []string `json:"pivot_huge"`
}

func pickCmd(args []string) error {
	fs := flag.NewFlagSet("pick", flag.ExitOnError)
	dbp := fs.String("db", "", "index.db copy")
	out := fs.String("out", "picks.json", "output")
	n := fs.Int("n", 20, "sets and keys per kind")
	_ = fs.Parse(args)
	if err := notLive(*dbp); err != nil {
		return err
	}
	db, err := openRaw(*dbp, true)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	var p picks
	// Samples spread over the id range, of every polarity, with enough keys.
	var maxID int64
	if err := db.QueryRow(`SELECT max(id) FROM sample`).Scan(&maxID); err != nil {
		return err
	}
	for i := 0; len(p.Prevalence) < *n && i < 50**n; i++ {
		sid := 1 + (maxID*int64(i*7919+13))/int64(50**n)%maxID
		rows, err := db.Query(`SELECT ek.key FROM posting p JOIN evidence_key ek ON ek.id = p.key_id WHERE p.sample_id = ? LIMIT 2000`, sid)
		if err != nil {
			return err
		}
		var keys []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				return err
			}
			keys = append(keys, k)
		}
		_ = rows.Close()
		if len(keys) >= 500 {
			p.Prevalence = append(p.Prevalence, keys)
		}
	}
	q := func(sql string) ([]string, error) {
		rows, err := db.Query(sql, *n)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				return nil, err
			}
			out = append(out, k)
		}
		return out, rows.Err()
	}
	if p.Pivot500, err = q(`SELECT ek.key FROM prevalence pr JOIN evidence_key ek ON ek.id = pr.key_id
		WHERE pr.mal_files + pr.good_files BETWEEN 480 AND 520 ORDER BY pr.key_id % 9973, pr.key_id LIMIT ?`); err != nil {
		return err
	}
	if p.PivotHuge, err = q(`SELECT ek.key FROM prevalence pr JOIN evidence_key ek ON ek.id = pr.key_id
		ORDER BY pr.mal_files + pr.good_files DESC LIMIT ?`); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", " ")
	if err != nil {
		return err
	}
	tot := 0
	for _, s := range p.Prevalence {
		tot += len(s)
	}
	fmt.Printf("picked %d prevalence sets (%d keys), %d pivot-500 keys, %d huge keys\n", len(p.Prevalence), tot, len(p.Pivot500), len(p.PivotHuge))
	return os.WriteFile(*out, b, 0o600)
}

// timings summarizes a list of durations.
type timings []time.Duration

func (t timings) String() string {
	if len(t) == 0 {
		return "-"
	}
	s := slices.Clone(t)
	slices.Sort(s)
	pct := func(p int) time.Duration { return s[max(0, (len(s)*p+99)/100-1)] }
	return fmt.Sprintf("p50 %v  p95 %v  max %v  (n=%d)", pct(50).Round(10*time.Microsecond), pct(95).Round(10*time.Microsecond), s[len(s)-1].Round(10*time.Microsecond), len(s))
}

func budgetCmd(args []string) error {
	fs := flag.NewFlagSet("budget", flag.ExitOnError)
	dbp := fs.String("db", "", "index.db copy")
	pp := fs.String("picks", "picks.json", "picks file")
	lean := fs.Bool("lean", false, "the db is in the lean schema")
	reps := fs.Int("reps", 5, "warm repeats")
	par := fs.Int("par", 1, "prevalence lookups split into this many concurrent chunks")
	_ = fs.Parse(args)
	if err := notLive(*dbp); err != nil {
		return err
	}
	b, err := os.ReadFile(*pp)
	if err != nil {
		return err
	}
	var p picks
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	ctx := context.Background()
	var prev func([]string) (int, error)
	var pivot func(string, int) (int, int, error)
	if *lean {
		db, err := openRaw(*dbp, true)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		db.SetMaxOpenConns(32)
		prev = func(keys []string) (int, error) { return leanPrevalence(ctx, db, keys) }
		pivot = func(k string, lim int) (int, int, error) { return leanPivot(ctx, db, k, lim) }
	} else {
		start := time.Now()
		db, err := index.Open(ctx, *dbp)
		if err != nil {
			return err
		}
		fmt.Printf("index.Open: %v\n", time.Since(start))
		defer func() { _ = db.Close() }()
		prev = func(keys []string) (int, error) {
			m, err := db.Prevalence(ctx, keys)
			return len(m), err
		}
		pivot = func(k string, lim int) (int, int, error) {
			r, err := db.Pivot(ctx, k, index.PivotOptions{Limit: lim})
			return len(r.Rows), r.Total, err
		}
	}
	if *par > 1 {
		one := prev
		prev = func(keys []string) (int, error) { return parallel(keys, *par, one) }
	}
	run := func(name string, n int, fn func(i int) (string, error)) error {
		var first, warm timings
		var note string
		for i := range n {
			s := time.Now()
			nt, err := fn(i)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			first = append(first, time.Since(s))
			if i == 0 {
				note = nt
			}
			for range *reps {
				s := time.Now()
				if _, err := fn(i); err != nil {
					return err
				}
				warm = append(warm, time.Since(s))
			}
		}
		fmt.Printf("%-22s first: %s\n%-22s warm:  %s   e.g. %s\n", name, first, "", warm, note)
		return nil
	}
	if err := run("prevalence ≤2000 keys", len(p.Prevalence), func(i int) (string, error) {
		n, err := prev(p.Prevalence[i])
		return fmt.Sprintf("%d keys asked, %d answered", len(p.Prevalence[i]), n), err
	}); err != nil {
		return err
	}
	if err := run("pivot ~500", len(p.Pivot500), func(i int) (string, error) {
		n, tot, err := pivot(p.Pivot500[i], 500)
		return fmt.Sprintf("%d rows of %d", n, tot), err
	}); err != nil {
		return err
	}
	return run("pivot largest", len(p.PivotHuge), func(i int) (string, error) {
		n, tot, err := pivot(p.PivotHuge[i], index.DefaultPivotLimit)
		return fmt.Sprintf("%d rows of %d", n, tot), err
	})
}

// parallel splits keys into n chunks looked up at once, on n connections
// of the read pool: a cold index is random page reads, and one query
// issues them one at a time.
func parallel(keys []string, n int, fn func([]string) (int, error)) (int, error) {
	size := (len(keys) + n - 1) / n
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	var first error
	for c := range slices.Chunk(keys, max(size, 1)) {
		wg.Go(func() {
			got, err := fn(c)
			mu.Lock()
			defer mu.Unlock()
			total += got
			if err != nil && first == nil {
				first = err
			}
		})
	}
	wg.Wait()
	return total, first
}

// leanPrevalenceSQL is index.Prevalence over the lean schema: a key is
// found through key_hash and checked against its text; a key that is not
// one may be a lone row, answered from its one sample.
const leanPrevalenceSQL = `
WITH j AS MATERIALIZED (SELECT DISTINCT value->>0 AS key, value->>1 AS h, unhex(value->>2) AS h2 FROM json_each(?1))
SELECT key, mal_files, good_files, gen, stale FROM (
  SELECT j.key, p.key_id AS has, coalesce(p.mal_files, 0) AS mal_files,
    coalesce(p.good_files, 0) AS good_files, coalesce(p.gen, 0) AS gen,
    ek.kind = 0 AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = ek.id AND r.indexed_hash = r.source_hash) AS stale
  FROM j JOIN key_hash kh ON kh.h = j.h JOIN evidence_key ek ON ek.id = kh.id AND ek.key = j.key
  LEFT JOIN prevalence p ON p.key_id = ek.id)
WHERE has IS NOT NULL OR stale
UNION ALL
SELECT j.key,
  coalesce((SELECT max(c.polarity = 'mal') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = l.sample_id), 0) AS mal,
  coalesce((SELECT max(c.polarity = 'good') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = l.sample_id), 0),
  0, 0
FROM j JOIN lone l ON l.h = j.h2`

func leanArg(keys []string) (string, error) {
	rows := make([][3]any, len(keys))
	for i, k := range keys {
		rows[i] = [3]any{k, h64(k), hex.EncodeToString(h128(k))}
	}
	b, err := json.Marshal(rows)
	return string(b), err
}

func leanPrevalence(ctx context.Context, db *sql.DB, keys []string) (int, error) {
	arg, err := leanArg(keys)
	if err != nil {
		return 0, err
	}
	rows, err := db.QueryContext(ctx, leanPrevalenceSQL, arg)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var k string
		var a, d, g, st int64
		if err := rows.Scan(&k, &a, &d, &g, &st); err != nil {
			return 0, err
		}
		n++
	}
	// The totals, as index.Prevalence reads them with every answer.
	var mt, gt int64
	if err := db.QueryRowContext(ctx, `SELECT coalesce((SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'mal_total'), 0),
		coalesce((SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'good_total'), 0)`).Scan(&mt, &gt); err != nil {
		return 0, err
	}
	return n, rows.Err()
}

// leanPivotSQL is index's pivotSQL row, unchanged: only the key lookup
// differs in the lean schema.
const leanPivotSQL = `
SELECT s.id, s.sha256, s.size, coalesce(s.format, ''), coalesce(s.tlsh, ''), coalesce(s.first_seen, 0), coalesce(s.built, 0),
  coalesce((SELECT max(c.polarity = 'mal') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT max(c.polarity = 'good') FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id), 0),
  coalesce((SELECT group_concat(name, ',') FROM (SELECT c.name FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id
    WHERE cm.sample_id = s.id ORDER BY c.name)), ''),
  coalesce((SELECT c.root || char(31) || cm.source FROM corpus_member cm JOIN corpus c ON c.id = cm.corpus_id WHERE cm.sample_id = s.id
    ORDER BY cm.corpus_id LIMIT 1), '')
FROM posting p JOIN sample s ON s.id = p.sample_id
WHERE p.key_id = ?1
ORDER BY p.sample_id
LIMIT ?2`

func leanPivot(ctx context.Context, db *sql.DB, key string, limit int) (int, int, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT ek.id FROM key_hash kh JOIN evidence_key ek ON ek.id = kh.id WHERE kh.h = ? AND ek.key = ?`, h64(key), key).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		var sid int64
		if err := tx.QueryRowContext(ctx, `SELECT sample_id FROM lone WHERE h = ?`, h128(key)).Scan(&sid); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, 0, nil
			}
			return 0, 0, err
		}
		return 1, 1, nil
	}
	if err != nil {
		return 0, 0, err
	}
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM posting WHERE key_id = ?`, id).Scan(&total); err != nil {
		return 0, 0, err
	}
	rows, err := tx.QueryContext(ctx, leanPivotSQL, id, limit)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var sid, size, fs, built int64
		var sha []byte
		var format, tlsh, corpora, src string
		var mal, good bool
		if err := rows.Scan(&sid, &sha, &size, &format, &tlsh, &fs, &built, &mal, &good, &corpora, &src); err != nil {
			return 0, 0, err
		}
		n++
	}
	return n, total, rows.Err()
}

// leanCmd rewrites a clone of index.db into the lean schema in place.
// counts is a SQLite file with kc(key_id, n): each key's posting count.
func leanCmd(args []string) error {
	fs := flag.NewFlagSet("lean", flag.ExitOnError)
	dbp := fs.String("db", "", "a clone of index.db, rewritten in place")
	counts := fs.String("counts", "", "SQLite file with kc(key_id, n)")
	vacuum := fs.Bool("vacuum", true, "VACUUM at the end")
	_ = fs.Parse(args)
	if err := notLive(*dbp); err != nil {
		return err
	}
	if err := notLive(*counts); err != nil {
		return err
	}
	db, err := openRaw(*dbp, false)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	steps := []string{
		`PRAGMA foreign_keys = off`,
		`PRAGMA journal_mode = off`,
		`PRAGMA synchronous = off`,
		`PRAGMA cache_size = -2000000`,
		`PRAGMA temp_store = file`,
		`ATTACH '` + *counts + `' AS s`,
		// A lone key: a feature key with one posting that no rule names.
		`CREATE TEMP TABLE gone AS SELECT kc.key_id FROM s.kc kc JOIN evidence_key ek ON ek.id = kc.key_id
		   WHERE kc.n = 1 AND ek.kind = 2 AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = ek.id)`,
		`CREATE UNIQUE INDEX temp.gone_id ON gone(key_id)`,
		`CREATE TABLE lone (h BLOB PRIMARY KEY, sample_id INTEGER NOT NULL) WITHOUT ROWID`,
		`INSERT OR IGNORE INTO lone SELECT h128(ek.key), p.sample_id FROM gone g JOIN evidence_key ek ON ek.id = g.key_id JOIN posting p ON p.key_id = g.key_id`,
		`CREATE INDEX lone_by_sample ON lone(sample_id)`,
		`DELETE FROM posting WHERE key_id IN (SELECT key_id FROM gone)`,
		`DELETE FROM prevalence WHERE key_id IN (SELECT key_id FROM gone)`,
		`CREATE TABLE ek2 (id INTEGER PRIMARY KEY, key TEXT NOT NULL, kind INTEGER NOT NULL, source TEXT NOT NULL, engine_id INTEGER REFERENCES engine(id))`,
		`INSERT INTO ek2 SELECT id, key, kind, source, engine_id FROM evidence_key WHERE id NOT IN (SELECT key_id FROM gone)`,
		`DROP TABLE evidence_key`,
		`ALTER TABLE ek2 RENAME TO evidence_key`,
		`CREATE TABLE key_hash (h INTEGER NOT NULL, id INTEGER NOT NULL, PRIMARY KEY (h, id)) WITHOUT ROWID`,
		`INSERT INTO key_hash SELECT h64(key), id FROM evidence_key ORDER BY 1`,
		`DETACH s`,
	}
	if *vacuum {
		steps = append(steps, `VACUUM`)
	}
	for _, q := range steps {
		s := time.Now()
		if _, err := db.Exec(q); err != nil {
			return fmt.Errorf("%s: %w", firstLine(q), err)
		}
		fmt.Printf("%7.1fs  %s\n", time.Since(s).Seconds(), firstLine(q))
	}
	var lone, keys, collide int64
	_ = db.QueryRow(`SELECT count(*) FROM lone`).Scan(&lone)
	_ = db.QueryRow(`SELECT count(*) FROM evidence_key`).Scan(&keys)
	_ = db.QueryRow(`SELECT count(*) FROM (SELECT h FROM key_hash GROUP BY h HAVING count(*) > 1)`).Scan(&collide)
	fmt.Printf("lone rows %d, keys %d, key_hash collisions %d\n", lone, keys, collide)
	return nil
}

func firstLine(q string) string {
	q = strings.Join(strings.Fields(q), " ")
	if len(q) > 90 {
		q = q[:90] + "…"
	}
	return q
}

var _ = evidence.KindFeature
