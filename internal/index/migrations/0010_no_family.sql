-- Family does not exist. Nothing set one but a labels
-- import nobody ran, so every count of them was 0. The three tables go,
-- and the columns that counted them.
--
-- Checked against the SQLite the binary carries (3.54.1): DROP COLUMN
-- takes all five columns, rule.labels_family_id's REFERENCES included.
-- prevalence and probe use it. rule is small and is rebuilt instead (ids
-- kept), so its stored text has no "labeling rules" comment left behind.
-- Nothing references rule, and family goes after the last table that
-- named it, so foreign keys stay on.
DROP TABLE sample_family;
DROP TABLE family_alias;

CREATE TABLE rule_new (
  id INTEGER PRIMARY KEY,
  ruleset_id INTEGER REFERENCES ruleset(id),
  name TEXT NOT NULL,
  source_hash BLOB NOT NULL,           -- sha256 of normalized rule text
  key_id INTEGER REFERENCES evidence_key(id),
  status TEXT NOT NULL CHECK (status IN ('draft','published')),
  indexed_hash BLOB,                   -- the source the set's postings were built from
  UNIQUE (ruleset_id, name)
);
INSERT INTO rule_new SELECT id, ruleset_id, name, source_hash, key_id, status, indexed_hash FROM rule ORDER BY id;
DROP TABLE rule;
ALTER TABLE rule_new RENAME TO rule;
CREATE INDEX rule_by_key ON rule(key_id);

DROP TABLE family;

ALTER TABLE prevalence DROP COLUMN mal_families;
ALTER TABLE prevalence DROP COLUMN mal_unlabeled;
ALTER TABLE probe DROP COLUMN mal_families;
ALTER TABLE probe DROP COLUMN mal_unlabeled;
