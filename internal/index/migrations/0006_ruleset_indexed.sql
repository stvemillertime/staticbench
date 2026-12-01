-- ruleset.indexed_at is when a pass that indexed the
-- set's matches last finished (unix seconds): `corpus analyze` for prod,
-- `corpus reindex --ruleset <set>` or Settings' [re-index] for any set.
-- NULL: never. Settings shows it on the set's row.
ALTER TABLE ruleset ADD COLUMN indexed_at INTEGER;

-- A set that was ever completely indexed before this migration: prod, when
-- some rule of it has postings built from its source. The time is the
-- newest finished generation, the closest thing the index kept.
UPDATE ruleset SET indexed_at = (SELECT max(g.finished) FROM generation g)
WHERE EXISTS (SELECT 1 FROM rule r WHERE r.ruleset_id = ruleset.id AND r.indexed_hash IS NOT NULL);
