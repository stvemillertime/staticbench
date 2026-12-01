-- Background prevalence probes
-- (the tables live here, not in a probes.db).
--
-- A probe is a YARA-X pattern measured over the corpora by the carousel
-- scan, keyed by the sha256 of its normalized pattern text, so the same
-- string flagged in a later case is answered from here. Probe hits are
-- matches of machine-written probe rules: they are not postings and never
-- feed prevalence, pivots or evidence_key.
--
-- state: 'done' (every corpus sample of scanned_gen was scanned) or
-- 'common' (stopped early at the goodware threshold, so its counts are
-- lower bounds). 'queued' and 'running' are reserved for a later resumable
-- carousel; this branch persists only finished probes.
-- The counts are recomputed from probe_hit and the current memberships
-- whenever hits are added or a corpus removal drops samples.
CREATE TABLE probe (
  id INTEGER PRIMARY KEY,
  pattern_hash BLOB UNIQUE NOT NULL,   -- sha256 of the normalized YARA-X pattern
  pattern TEXT NOT NULL,               -- the strings: lines, variables $p, $p2, ...
  first_flag TEXT,                     -- '<sha256 prefix>/F-0007'
  state TEXT NOT NULL CHECK (state IN ('queued','running','done','common')),
  mal_files INTEGER NOT NULL DEFAULT 0,
  mal_families INTEGER NOT NULL DEFAULT 0,
  mal_unlabeled INTEGER NOT NULL DEFAULT 0,
  good_files INTEGER NOT NULL DEFAULT 0,
  scanned_gen INTEGER NOT NULL DEFAULT 0, -- index generation fully covered
  updated INTEGER NOT NULL DEFAULT 0      -- unix seconds
);

CREATE TABLE probe_hit (
  probe_id INTEGER NOT NULL REFERENCES probe(id) ON DELETE CASCADE,
  sample_id INTEGER NOT NULL REFERENCES sample(id),
  PRIMARY KEY (probe_id, sample_id)
) WITHOUT ROWID;
-- Deleting a sample checks probe_hit by sample_id (foreign keys are on).
CREATE INDEX probe_hit_by_sample ON probe_hit(sample_id);
