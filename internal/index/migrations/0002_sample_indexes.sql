-- Gate finding 3: corpus_member and source_file had no index on sample_id,
-- so deleting a sample checked both tables' foreign keys by full scan and
-- the orphan query scanned corpus_member per sample. M1 pivots (samples by
-- membership) need the same lookups.
CREATE INDEX corpus_member_by_sample ON corpus_member(sample_id);
CREATE INDEX source_file_by_sample ON source_file(sample_id);
