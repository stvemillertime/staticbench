-- sb:foreign_keys=off
-- sb:compact
-- The lean schema, made from the index by SQL, no engine
-- runs. It needs foreign keys off (the first line) to rebuild
-- evidence_key; the migrator checks them before it commits, and compacts
-- the file afterwards (VACUUM).

-- Each key's postings, at most 2 counted.
CREATE TEMP TABLE kc (key_id INTEGER PRIMARY KEY, n INTEGER NOT NULL);
INSERT INTO temp.kc SELECT key_id, count(*) FROM posting GROUP BY key_id;

-- Feature keys of the features slot that one sample or none carries,
-- named by no rule.
CREATE TEMP TABLE gone (key_id INTEGER PRIMARY KEY, n INTEGER NOT NULL);
INSERT INTO temp.gone SELECT ek.id, coalesce(kc.n, 0) FROM evidence_key ek LEFT JOIN temp.kc kc ON kc.key_id = ek.id
  WHERE ek.kind = 2 AND substr(ek.key, 1, 15) <> 'feature:plugin.' AND coalesce(kc.n, 0) <= 1
    AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = ek.id);

-- A key one sample carries is a row of lone: the first 16 bytes of its
-- text's sha256, and the sample.
CREATE TABLE lone (
  h BLOB PRIMARY KEY,
  sample_id INTEGER NOT NULL REFERENCES sample(id)
) WITHOUT ROWID;
INSERT INTO lone (h, sample_id) SELECT sb_h128(ek.key), p.sample_id FROM temp.gone g
  JOIN evidence_key ek ON ek.id = g.key_id JOIN posting p ON p.key_id = g.key_id
  WHERE g.n = 1 ORDER BY 1
  ON CONFLICT DO NOTHING;
CREATE INDEX lone_by_sample ON lone(sample_id);

DELETE FROM posting WHERE key_id IN (SELECT key_id FROM temp.gone WHERE n = 1);
DELETE FROM prevalence WHERE key_id IN (SELECT key_id FROM temp.gone);
DELETE FROM dirty_key WHERE key_id IN (SELECT key_id FROM temp.gone);

-- evidence_key without UNIQUE(key): its text once. The ids are kept, so
-- posting's varints stay short.
CREATE TABLE evidence_key_lean (
  id INTEGER PRIMARY KEY,
  key TEXT NOT NULL,
  kind INTEGER NOT NULL,
  source TEXT NOT NULL,
  engine_id INTEGER REFERENCES engine(id)
);
INSERT INTO evidence_key_lean SELECT id, key, kind, source, engine_id FROM evidence_key
  WHERE id NOT IN (SELECT key_id FROM temp.gone) ORDER BY id;
DROP TABLE evidence_key;
ALTER TABLE evidence_key_lean RENAME TO evidence_key;

-- A key is found by the first 8 bytes of its text's sha256; the text is
-- then compared.
CREATE TABLE key_hash (
  h INTEGER NOT NULL,
  id INTEGER NOT NULL,
  PRIMARY KEY (h, id)
) WITHOUT ROWID;
INSERT INTO key_hash SELECT sb_h64(key), id FROM evidence_key ORDER BY 1, 2;

DROP TABLE temp.kc;
DROP TABLE temp.gone;

-- Each watched corpus's directories as its last sweep saw
-- them (corpus.DirMemo, kept across sessions): a directory whose time and
-- entry count are unchanged is trusted.
CREATE TABLE source_dir (
  corpus_id INTEGER NOT NULL REFERENCES corpus(id),
  path TEXT NOT NULL,                  -- relative to corpus.root, '' for the root
  mtime_ns INTEGER NOT NULL,
  entries INTEGER NOT NULL,
  PRIMARY KEY (corpus_id, path)
) WITHOUT ROWID;
