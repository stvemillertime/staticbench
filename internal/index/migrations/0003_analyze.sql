-- Ingest steps 3-4.
--
-- engine.slot names the role an adapter fills ('yara-x', 'features'), so a
-- sample's run under a newer adapter version replaces the older one's row.
-- The only engine rows before this migration are the rule-set sync's.
ALTER TABLE engine ADD COLUMN slot TEXT;
UPDATE engine SET slot = 'yara-x' WHERE name = 'yara-x';

-- sample_engine.config is Engine.Config() at the run (the rule sets'
-- compiled_hash, 'features/1'): a sample is analyzed when it has a row for
-- the current engine and config.
ALTER TABLE sample_engine ADD COLUMN config TEXT NOT NULL DEFAULT '';
CREATE INDEX sample_engine_by_engine ON sample_engine(engine_id, config);

-- rule.indexed_hash is the source_hash the rule's postings were last built
-- from; changed rules are indexed_hash IS NOT source_hash. rule_by_key backs
-- the stale ('~') check in prevalence lookups.
ALTER TABLE rule ADD COLUMN indexed_hash BLOB;
CREATE INDEX rule_by_key ON rule(key_id);

-- Keys whose postings changed since their prevalence was computed. Posting
-- transactions add to it, and the end of a run recomputes and clears it in
-- one transaction, so an interrupted run's keys are recomputed by the next.
CREATE TABLE dirty_key (key_id INTEGER PRIMARY KEY);
