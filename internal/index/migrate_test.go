package index

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"staticbench/internal/engine/yarax/modschema"
)

var update = flag.Bool("update", false, "rewrite golden files")

func openTest(t *testing.T) *DB {
	t.Helper()
	db, err := Open(context.Background(), filepath.Join(t.TempDir(), "index.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// schemaDump renders sqlite_schema, user_version and meta in a stable order.
func schemaDump(t *testing.T, db *sql.DB) string {
	t.Helper()
	ctx := context.Background()
	var b strings.Builder
	v, err := userVersion(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&b, "-- user_version %d\n", v)
	rows, err := db.QueryContext(ctx, `SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_schema ORDER BY tbl_name, type DESC, name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var typ, name, tbl, text string
		if err := rows.Scan(&typ, &name, &tbl, &text); err != nil {
			t.Fatal(err)
		}
		if text == "" {
			text = "(automatic)"
		}
		fmt.Fprintf(&b, "\n-- %s %s on %s\n%s;\n", typ, name, tbl, text)
	}
	mrows, err := db.QueryContext(ctx, `SELECT k, v FROM meta WHERE k IN ('key_grammar', 'store_layout') ORDER BY k`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mrows.Close() }()
	b.WriteString("\n-- meta\n")
	for mrows.Next() {
		var k, v string
		if err := mrows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s=%s\n", k, v)
	}
	return b.String()
}

// TestGoldenSchema pins the migrated schema. Run with -update after adding a
// migration, and review the diff: schema drift must be deliberate.
func TestGoldenSchema(t *testing.T) {
	db := openTest(t)
	got := schemaDump(t, db.w)
	golden := filepath.Join("testdata", "schema.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/index -run TestGoldenSchema -update)", err)
	}
	if got != string(want) {
		t.Fatalf("schema differs from %s; rerun with -update and review the diff.\n%s", golden, got)
	}
}

func TestMigratingTwiceIsANoOp(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := filepath.Join(dir, "index.db")
	db, err := Open(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	first := schemaDump(t, db.w)
	if err := db.Write(ctx, func(tx *Tx) error {
		_, err := tx.AddCorpus(ctx, Corpus{Name: "malware", Polarity: Mal, Root: "/x"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if second := schemaDump(t, db.w); second != first {
		t.Fatalf("schema changed on reopen:\n%s\nvs\n%s", first, second)
	}
	if _, err := db.Corpus(ctx, "malware"); err != nil {
		t.Fatalf("data lost on reopen: %v", err)
	}
	if bak, _ := filepath.Glob(p + ".bak-*"); len(bak) != 0 {
		t.Fatalf("no-op open wrote a backup: %v", bak)
	}
	if SchemaVersion() != 12 {
		t.Fatalf("SchemaVersion() = %d", SchemaVersion())
	}
}

func withMigration(t *testing.T, extra ...string) migrations {
	t.Helper()
	fsys := fstest.MapFS{"m/0001_init.sql": {Data: []byte(embedded[0].sql)}}
	for i, q := range extra {
		fsys[fmt.Sprintf("m/%04d_step.sql", i+2)] = &fstest.MapFile{Data: []byte(q)}
	}
	ms, err := loadMigrations(fsys, "m")
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

func TestUpgradeBacksUpFirst(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	v1 := withMigration(t)
	v2 := withMigration(t, `CREATE TABLE extra (x INTEGER); INSERT INTO meta VALUES ('extra', 'yes');`)

	db, err := open(ctx, p, v1)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, func(tx *Tx) error {
		_, err := tx.AddCorpus(ctx, Corpus{Name: "goodware", Polarity: Good, Root: "/g"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	// A stale backup from an earlier upgrade is not overwritten.
	if err := os.WriteFile(p+".bak-1", []byte("older"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p+".bak-notes", []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err = open(ctx, p, v2)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := db.Meta(ctx, "extra"); v != "yes" {
		t.Fatalf("migration 2 not applied: meta extra=%q", v)
	}
	_ = db.Close()
	// The new backup went next to the stale one, which the successful
	// upgrade then pruned; unrelated files are left alone.
	if _, err := os.Stat(p + ".bak-1"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale backup not pruned: %v", err)
	}
	if b, _ := os.ReadFile(p + ".bak-notes"); string(b) != "mine" {
		t.Fatal("a file that is not a backup was touched")
	}
	bak, err := sql.Open("sqlite3", dsn(p+".bak-1.2", true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bak.Close() }()
	var name string
	if err := bak.QueryRowContext(ctx, `SELECT name FROM corpus`).Scan(&name); err != nil || name != "goodware" {
		t.Fatalf("backup content: %q, %v", name, err)
	}
	if v, _ := userVersion(ctx, bak); v != 1 {
		t.Fatalf("backup user_version %d, want 1", v)
	}

	// An older binary refuses the newer database.
	if _, err := open(ctx, p, v1); !errors.Is(err, ErrNewerSchema) {
		t.Fatalf("old binary on new db: %v", err)
	}
}

func TestFailedMigrationRollsBack(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := open(ctx, p, withMigration(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := open(ctx, p, withMigration(t, `CREATE TABLE half (x); THIS IS NOT SQL;`)); err == nil {
		t.Fatal("bad migration applied")
	}
	db, err = open(ctx, p, withMigration(t))
	if err != nil {
		t.Fatalf("db unusable after failed migration: %v", err)
	}
	defer func() { _ = db.Close() }()
	var n int
	if err := db.w.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE name = 'half'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("partial migration left table behind (n=%d, %v)", n, err)
	}
}

func TestRefusesForeignDatabase(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "other.db")
	raw, err := sql.Open("sqlite3", dsn(p, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `CREATE TABLE notours (x)`); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	if _, err := Open(ctx, p); !errors.Is(err, ErrForeignDB) {
		t.Fatalf("got %v, want ErrForeignDB", err)
	}
}

func TestLoadMigrationsValidates(t *testing.T) {
	for name, fsys := range map[string]fstest.MapFS{
		"gap":      {"m/0001_a.sql": {}, "m/0003_c.sql": {}},
		"dup":      {"m/0001_a.sql": {}, "m/0001_b.sql": {}},
		"bad name": {"m/0001_a.sql": {}, "m/2_b.sql": {}},
		"empty":    {"m/README": {}},
	} {
		if _, err := loadMigrations(fsys, "m"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPragmas(t *testing.T) {
	ctx := context.Background()
	db := openTest(t)
	for pragma, want := range map[string]string{
		"journal_mode": "wal", "foreign_keys": "1", "synchronous": "1", "busy_timeout": "5000",
	} {
		var got string
		if err := db.w.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("writer %s = %s, want %s", pragma, got, want)
		}
	}
	var fk string
	if err := db.r.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != "1" {
		t.Errorf("reader foreign_keys = %s, %v", fk, err)
	}
	if _, err := db.r.ExecContext(ctx, `INSERT INTO meta VALUES ('x', 'y')`); err == nil {
		t.Error("read pool accepted a write")
	}
}

func TestPathWithAwkwardCharacters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a dir?#%")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "index.db")
	db, err := Open(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("database not at %q: %v", p, err)
	}
}

// A failed upgrade prunes nothing: the older backups and the new one stay.
func TestFailedMigrationKeepsBackups(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := open(ctx, p, withMigration(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if err := os.WriteFile(p+".bak-0", []byte("older"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := open(ctx, p, withMigration(t, `THIS IS NOT SQL;`)); err == nil {
		t.Fatal("bad migration applied")
	}
	for _, b := range []string{".bak-0", ".bak-1"} {
		if _, err := os.Stat(p + b); err != nil {
			t.Errorf("%s: %v", b, err)
		}
	}
}

// TestMigration0005Backfill: upgrading an index that already holds samples
// fills sample.built from their feature:pe.timestamp postings, leaves a
// sample with no such key empty, and takes a month no compiler wrote
// (1970, 2106) for no date.
func TestMigration0005Backfill(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := open(ctx, p, embedded[:4])
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`INSERT INTO generation (gen, started) VALUES (1, 0)`,
		`INSERT INTO sample (id, sha256, size, ingested_gen) VALUES (1, x'01', 1, 1), (2, x'02', 1, 1), (3, x'03', 1, 1), (4, x'04', 1, 1)`,
		`INSERT INTO evidence_key (id, key, kind, source) VALUES (10, 'feature:pe.timestamp=2011-10', 'feature', 'features'),
			(11, 'feature:pe.timestamp=1970-01', 'feature', 'features'), (12, 'feature:pe.timestampx=2012-01', 'feature', 'features'),
			(13, 'feature:pe.timestamp=2106-02', 'feature', 'features')`,
		`INSERT INTO posting (key_id, sample_id) VALUES (10, 1), (11, 2), (12, 3), (13, 4)`,
	}
	for _, q := range stmts {
		if _, err := db.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	db, err = open(ctx, p, embedded[:5])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	got := map[int64]sql.NullInt64{}
	rows, err := db.r.QueryContext(ctx, `SELECT id, built FROM sample`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		var b sql.NullInt64
		if err := rows.Scan(&id, &b); err != nil {
			t.Fatal(err)
		}
		got[id] = b
	}
	if got[1].Int64 != 1317427200 || got[2].Valid || got[3].Valid || got[4].Valid {
		t.Errorf("built after the backfill: %+v", got)
	}
}

// TestMigration0006RulesetIndexed: an index with a prod set indexed before
// the upgrade gets an indexed_at from its newest finished generation; a
// set with no indexed rule gets none, and SetRulesetIndexed records one.
func TestMigration0006RulesetIndexed(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := open(ctx, p, embedded[:5])
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`INSERT INTO generation (gen, started, finished) VALUES (1, 100, 1000), (2, 2000, 3000)`,
		`INSERT INTO ruleset (id, name, role, path) VALUES (1, 'prod', 'prod', '/p'), (2, 'drafts', 'drafts', '/d')`,
		`INSERT INTO rule (ruleset_id, name, source_hash, status, indexed_hash) VALUES (1, 'A', x'01', 'published', x'01'), (2, 'B', x'02', 'draft', NULL)`,
	}
	for _, q := range stmts {
		if _, err := db.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	db, err = open(ctx, p, embedded[:6])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	got, err := db.RulesetsIndexed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["prod"].Unix() != 3000 {
		t.Fatalf("after the upgrade: %v", got)
	}
	if err := db.Write(ctx, func(tx *Tx) error { return tx.SetRulesetIndexed(ctx, "drafts", time.Unix(5000, 0)) }); err != nil {
		t.Fatal(err)
	}
	if got, _ = db.RulesetsIndexed(ctx); got["drafts"].Unix() != 5000 {
		t.Fatalf("drafts after SetRulesetIndexed: %v", got)
	}
}

// TestMigration0008Common: a features-slot key on more than 10,000
// samples becomes common with its counts kept and its postings gone; a
// key on 10,000, a rule key and an engine plugin's key on as many stay.
func TestMigration0008Common(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := open(ctx, p, embedded[:7])
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10001)
		 INSERT INTO sample (id, sha256, size, ingested_gen) SELECT i, randomblob(32), 1, 1 FROM n`,
		`INSERT INTO evidence_key (id, key, kind, source) VALUES
		   (1, 'feature:pe.is_pe=true', 2, 'yarax-dump'), (2, 'feature:pe.machine=i386', 2, 'yarax-dump'),
		   (3, 'yara:prod/Everywhere', 1, 'prod'), (4, 'feature:plugin.x.y=1', 2, 'plugin.x')`,
		`INSERT INTO posting (key_id, sample_id) SELECT k.id, s.id FROM evidence_key k, sample s WHERE k.id <> 2`,
		`INSERT INTO posting (key_id, sample_id) SELECT 2, id FROM sample WHERE id <= 10000`,
		`INSERT INTO prevalence (key_id, mal_files, mal_families, good_files, gen) SELECT id, 9000, 0, 1001, 1 FROM evidence_key`,
		`INSERT INTO dirty_key (key_id) VALUES (1)`,
		`INSERT INTO key_hash (h, id) SELECT sb_h64(key), id FROM evidence_key`,
	}
	for _, q := range stmts {
		if _, err := db.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	db, err = open(ctx, p, embedded[:8])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var common, kept1, dirty int
	for q, dst := range map[string]*int{
		`SELECT group_concat(key_id) FROM common_key`:   &common,
		`SELECT count(*) FROM posting WHERE key_id = 1`: &kept1,
		`SELECT count(*) FROM dirty_key`:                &dirty,
	} {
		if err := db.r.QueryRowContext(ctx, q).Scan(dst); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if common != 1 || kept1 != 0 || dirty != 0 {
		t.Fatalf("common_key %d (want key 1 alone), key 1's postings %d, dirty %d", common, kept1, dirty)
	}
	prev, err := db.Prevalence(ctx, []string{"feature:pe.is_pe=true", "feature:pe.machine=i386"})
	if err != nil {
		t.Fatal(err)
	}
	if p := prev["feature:pe.is_pe=true"]; !p.Common || p.MalFiles != 9000 || p.GoodFiles != 1001 {
		t.Fatalf("common key's prevalence: %+v", p)
	}
	if p := prev["feature:pe.machine=i386"]; p.Common {
		t.Fatalf("a key on exactly 10,000 went common")
	}
}

// TestMigration0009BytesKeys: the keys features/4 wrote for the paths
// features/5 reads as UTF-16 or hex go, common or not, with their
// postings, prevalence, common_key, dirty_key and key_hash rows. Keys of
// other paths, a text-class bytes path with zero bytes in it and rule
// keys stay.
func TestMigration0009BytesKeys(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := open(ctx, p, embedded[:8])
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`INSERT INTO sample (id, sha256, size, ingested_gen) VALUES (1, randomblob(32), 1, 1), (2, randomblob(32), 1, 1)`,
		`INSERT INTO evidence_key (id, key, kind, source) VALUES
		   (1, 'feature:pe.resources.type_string=M%00U%00I%00', 2, 'yarax-dump'),
		   (2, 'feature:dotnet.user_strings=F%00o%00', 2, 'yarax-dump'),
		   (3, 'feature:dotnet.assembly_refs.public_key_or_token=%B7z\V%194%E0%89', 2, 'yarax-dump'),
		   (4, 'feature:pe.sections.name=.text', 2, 'yarax-dump'),
		   (5, 'feature:pe.pdb_path=a%00b', 2, 'yarax-dump'),
		   (6, 'yara:prod/R', 1, 'prod')`,
		`INSERT INTO common_key (key_id) VALUES (1), (4)`,
		`INSERT INTO posting (key_id, sample_id) VALUES (2, 1), (2, 2), (3, 1), (3, 2), (5, 1), (5, 2), (6, 1)`,
		`INSERT INTO prevalence (key_id, mal_files, mal_families, good_files, gen) SELECT id, 20000, 0, 1, 1 FROM evidence_key`,
		`INSERT INTO dirty_key (key_id) VALUES (2), (5)`,
		`INSERT INTO key_hash (h, id) SELECT sb_h64(key), id FROM evidence_key`,
	}
	for _, q := range stmts {
		if _, err := db.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	db, err = open(ctx, p, embedded[:9])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for q, want := range map[string]string{
		`SELECT group_concat(id) FROM (SELECT id FROM evidence_key ORDER BY id)`:            "4,5,6",
		`SELECT group_concat(key_id) FROM (SELECT key_id FROM common_key ORDER BY 1)`:       "4",
		`SELECT group_concat(key_id) FROM (SELECT DISTINCT key_id FROM posting ORDER BY 1)`: "5,6",
		`SELECT group_concat(key_id) FROM (SELECT key_id FROM prevalence ORDER BY 1)`:       "4,5,6",
		`SELECT group_concat(key_id) FROM (SELECT key_id FROM dirty_key ORDER BY 1)`:        "5",
		`SELECT group_concat(id) FROM (SELECT id FROM key_hash ORDER BY id)`:                "4,5,6",
	} {
		var got string
		if err := db.r.QueryRowContext(ctx, q).Scan(&got); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if got != want {
			t.Errorf("%s = %s, want %s", q, got, want)
		}
	}
}

// TestMigration0009Paths: the migration lists exactly modschema's UTF-16
// and binary paths, and BytesLegacy tells their old values apart.
func TestMigration0009Paths(t *testing.T) {
	src := embedded[8].sql
	paths := modschema.ReclassifiedPaths()
	for _, p := range paths {
		if !strings.Contains(src, "'"+p+"'") {
			t.Errorf("0009 does not list %s", p)
		}
	}
	list := regexp.MustCompile(`IN \(([^)]*)\)`).FindStringSubmatch(src)
	if list == nil || strings.Count(list[1], ",")+1 != len(paths) {
		t.Errorf("0009's IN list is not modschema's %d UTF-16 and binary paths: %q", len(paths), list)
	}
	if !BytesLegacy("feature:dotnet.user_strings=F%00o%00") || BytesLegacy("feature:pe.sections.name=a%00b") ||
		BytesLegacy("yara:prod/R") || BytesLegacy("not a key") {
		t.Error("BytesLegacy")
	}
}

// TestMigration0010NoFamily: an index with families, aliases, labels, a
// labeling rule and family counts goes through 0010. The family tables
// and columns are gone and every other table has the rows it had.
func TestMigration0010NoFamily(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := open(ctx, p, embedded[:9])
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`INSERT INTO generation (gen, started, finished, reason) VALUES (1, 1, 2, 'ingest')`,
		`INSERT INTO corpus (id, name, polarity, root, created) VALUES (1, 'malware', 'mal', '/m', 1)`,
		`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50)
		 INSERT INTO sample (id, sha256, size, ingested_gen) SELECT i, randomblob(32), 1, 1 FROM n`,
		`INSERT INTO corpus_member (corpus_id, sample_id, source) SELECT 1, id, 'f' || id FROM sample`,
		`INSERT INTO family (id, name) VALUES (1, 'emotet'), (2, 'qakbot')`,
		`INSERT INTO family_alias (alias, family_id) VALUES ('heodo', 1)`,
		`INSERT INTO sample_family (sample_id, family_id, label_source) SELECT id, 1 + id % 2, 'labels.csv' FROM sample WHERE id <= 40`,
		`INSERT INTO evidence_key (id, key, kind, source) VALUES
		   (1, 'feature:pe.is_pe=true', 2, 'yarax-dump'), (2, 'yara:prod/Emotet', 1, 'prod'), (3, 'yara:prod/Other', 1, 'prod')`,
		`INSERT INTO key_hash (h, id) SELECT sb_h64(key), id FROM evidence_key`,
		`INSERT INTO posting (key_id, sample_id) SELECT k.id, s.id FROM evidence_key k, sample s`,
		`INSERT INTO prevalence (key_id, mal_files, mal_families, mal_unlabeled, good_files, gen) SELECT id, 50, 2, 10, 7, 1 FROM evidence_key`,
		`INSERT INTO ruleset (id, name, role, path) VALUES (1, 'prod', 'prod', '/r')`,
		`INSERT INTO rule (id, ruleset_id, name, source_hash, key_id, status, labels_family_id, indexed_hash) VALUES
		   (5, 1, 'Emotet', x'01', 2, 'published', 1, x'aa'), (9, 1, 'Other', x'02', 3, 'draft', NULL, NULL)`,
		`INSERT INTO probe (id, pattern_hash, pattern, state, mal_files, mal_families, mal_unlabeled, good_files, scanned_gen, updated)
		   VALUES (1, x'0b', '$p = "x"', 'done', 12, 2, 3, 4, 1, 99)`,
		`INSERT INTO probe_hit (probe_id, sample_id) SELECT 1, id FROM sample WHERE id <= 12`,
	}
	for _, q := range stmts {
		if _, err := db.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	kept := []string{"generation", "corpus", "sample", "corpus_member", "evidence_key", "key_hash", "posting",
		"prevalence", "ruleset", "rule", "probe", "probe_hit"}
	count := func(db *DB) map[string]int {
		out := map[string]int{}
		for _, tb := range kept {
			var n int
			if err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM `+tb).Scan(&n); err != nil {
				t.Fatalf("%s: %v", tb, err)
			}
			out[tb] = n
		}
		return out
	}
	before := count(db)
	_ = db.Close()
	db, err = open(ctx, p, embedded[:10])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if after := count(db); !reflect.DeepEqual(before, after) {
		t.Fatalf("row counts changed:\nbefore %v\nafter  %v", before, after)
	}
	var left int
	if err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE lower(sql) LIKE '%famil%' OR lower(sql) LIKE '%unlabel%' OR lower(name) LIKE '%famil%'`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("%d schema objects still name a family", left)
	}
	var rules, probe, prev string
	for q, dst := range map[string]*string{
		`SELECT group_concat(id || ':' || name || ':' || status || ':' || key_id || ':' || coalesce(hex(indexed_hash), '-'), ' ') FROM (SELECT * FROM rule ORDER BY id)`: &rules,
		`SELECT mal_files || ' ' || good_files || ' ' || scanned_gen || ' ' || updated || ' ' || state FROM probe`:                                                       &probe,
		`SELECT group_concat(key_id || ':' || mal_files || ':' || good_files || ':' || gen, ' ') FROM (SELECT * FROM prevalence ORDER BY key_id)`:                        &prev,
	} {
		if err := db.r.QueryRowContext(ctx, q).Scan(dst); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if rules != "5:Emotet:published:2:AA 9:Other:draft:3:" {
		t.Errorf("rules: %s", rules)
	}
	if probe != "12 4 1 99 done" {
		t.Errorf("probe: %s", probe)
	}
	if prev != "1:50:7:1 2:50:7:1 3:50:7:1" {
		t.Errorf("prevalence: %s", prev)
	}
	var idx int
	if err := db.r.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE name = 'rule_by_key' AND tbl_name = 'rule'`).Scan(&idx); err != nil || idx != 1 {
		t.Errorf("rule_by_key index: %d %v", idx, err)
	}
}

// TestMigration0012OneRuleSet: the rule sets other than prod and drafts
// go, with their rules, keys, postings and prevalence; so does every
// yara-x.<set> slot with its runs and each set's indexed_config. drafts
// keeps its rule rows and keys and loses its postings, since nothing
// indexes it any more. prod, the features and the yara-x slot are as
// they were.
func TestMigration0012OneRuleSet(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "index.db")
	db, err := open(ctx, p, embedded[:11])
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`INSERT INTO generation (gen, started, finished, reason) VALUES (1, 1, 2, 'ingest')`,
		`INSERT INTO sample (id, sha256, size, ingested_gen) VALUES (1, randomblob(32), 1, 1), (2, randomblob(32), 1, 1)`,
		`INSERT INTO engine (id, name, version, slot) VALUES (1, 'yara-x', '1', 'yara-x'), (2, 'yara-x.sbrules', '1', 'yara-x.sbrules'),
		   (3, 'yara-x.drafts', '1', 'yara-x.drafts'), (4, 'features', '8', 'features')`,
		`INSERT INTO sample_engine (sample_id, engine_id, gen, status, config) SELECT s.id, e.id, 1, 'ok', 'c' FROM sample s, engine e`,
		`INSERT INTO evidence_key (id, key, kind, source, engine_id) VALUES
		   (1, 'yara:prod/P', 0, 'prod', 1), (2, 'yara:sbrules/S', 0, 'sbrules', 2), (3, 'yara:drafts/D', 0, 'drafts', 3),
		   (4, 'feature:pe.is_pe=true', 2, 'yarax-dump', 4), (5, 'yara:old/Orphan', 0, 'old', 2)`,
		`INSERT INTO key_hash (h, id) SELECT sb_h64(key), id FROM evidence_key`,
		`INSERT INTO posting (key_id, sample_id) SELECT k.id, s.id FROM evidence_key k, sample s`,
		`INSERT INTO prevalence (key_id, mal_files, good_files, gen) SELECT id, 2, 0, 1 FROM evidence_key`,
		`INSERT INTO dirty_key (key_id) VALUES (2), (3)`,
		`INSERT INTO ruleset (id, name, role, path, indexed_at) VALUES (1, 'prod', 'prod', '/p', 5), (2, 'sbrules', 'imported', '/s', 6), (3, 'drafts', 'drafts', '/d', 7)`,
		`INSERT INTO rule (id, ruleset_id, name, source_hash, key_id, status, indexed_hash) VALUES
		   (1, 1, 'P', x'01', 1, 'published', x'01'), (2, 2, 'S', x'02', 2, 'draft', x'02'), (3, 3, 'D', x'03', 3, 'draft', x'03')`,
		`INSERT INTO meta (k, v) VALUES ('indexed_config:prod', 'a'), ('indexed_config:sbrules', 'b'), ('indexed_config:drafts', 'c')`,
	}
	for _, q := range stmts {
		if _, err := db.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = db.Close()
	db, err = open(ctx, p, embedded[:12])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	list := func(q string) string {
		rows, err := db.r.QueryContext(ctx, q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct{ what, q, want string }{
		{"rule sets", `SELECT name FROM ruleset ORDER BY id`, "prod,drafts"},
		{"rules", `SELECT name FROM rule ORDER BY id`, "P,D"},
		{"keys", `SELECT key FROM evidence_key ORDER BY id`, "yara:prod/P,yara:drafts/D,feature:pe.is_pe=true"},
		{"key hashes", `SELECT id FROM key_hash ORDER BY id`, "1,3,4"},
		{"posted keys", `SELECT DISTINCT key_id FROM posting ORDER BY 1`, "1,4"},
		{"prevalence", `SELECT key_id FROM prevalence ORDER BY 1`, "1,4"},
		{"dirty keys", `SELECT count(*) FROM dirty_key`, "0"},
		{"engines", `SELECT slot FROM engine ORDER BY id`, "yara-x,features"},
		{"runs", `SELECT DISTINCT engine_id FROM sample_engine ORDER BY 1`, "1,4"},
		{"meta", `SELECT k FROM meta WHERE k LIKE 'indexed_config:%' ORDER BY k`, "indexed_config:prod"},
		{"drafts is not indexed", `SELECT count(*) FROM rule WHERE name = 'D' AND indexed_hash IS NULL AND key_id = 3`, "1"},
		{"drafts' key has no engine", `SELECT count(*) FROM evidence_key WHERE id = 3 AND engine_id IS NULL`, "1"},
		{"indexed_at", `SELECT name || ':' || coalesce(indexed_at, 'never') FROM ruleset ORDER BY id`, "prod:5,drafts:never"},
	} {
		if got := list(c.q); got != c.want {
			t.Errorf("%s: %s, want %s", c.what, got, c.want)
		}
	}
}
