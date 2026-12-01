-- sample.built is when the file says it was built (unix
-- seconds), not when it reached this disk: the PE header's TimeDateStamp,
-- to the month the features engine indexes it by. first_seen (the file's
-- mtime at ingest) stays, but no view shows it.
ALTER TABLE sample ADD COLUMN built INTEGER;

-- Backfill from the postings of feature:pe.timestamp=YYYY-MM, one pass over
-- those keys' postings. A month before 1980 or after 2100 is not a date a
-- compiler wrote and is left empty.
UPDATE sample SET built = t.ts
FROM (SELECT p.sample_id AS sid, CAST(strftime('%s', substr(k.key, 22) || '-01') AS INTEGER) AS ts
      FROM evidence_key k JOIN posting p ON p.key_id = k.id
      WHERE k.key >= 'feature:pe.timestamp=' AND k.key < 'feature:pe.timestamp>') AS t
WHERE sample.id = t.sid AND t.ts IS NOT NULL AND t.ts >= 315532800 AND t.ts < 4102444800;
