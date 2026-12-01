-- The exact times a sample carries, to the second, so a
-- pivot can ask for "this second" or "within a day of it" in any field.
-- The feature keys keep only the month (feature:pe.timestamp=2024-02).
-- path is evidence.StampPath's id of the field (1: pe.timestamp). The
-- features slot of corpus analyze writes a sample's rows (features/8);
-- junk times (evidence.JunkTime) are never written.
CREATE TABLE stamp (
  t INTEGER NOT NULL,          -- unix seconds
  sample_id INTEGER NOT NULL,
  path INTEGER NOT NULL,
  PRIMARY KEY (t, sample_id, path)
) WITHOUT ROWID;
CREATE INDEX stamp_by_sample ON stamp(sample_id);

-- Seeded from sample.built, the PE header's TimeDateStamp, so header
-- pivots work before the corpora are analyzed again. Left out: a built
-- that is only a month (the first second of one, which an index written
-- before exact times were kept holds) and Delphi's constant
-- (708992537, 1992-06-19 22:22:17). built is already within 1980-2099.
INSERT INTO stamp (t, sample_id, path)
SELECT built, id, 1 FROM sample
WHERE built >= 315532800 AND built < 4102444800 AND built <> 708992537
  AND NOT (built % 86400 = 0 AND strftime('%d', built, 'unixepoch') = '01');
