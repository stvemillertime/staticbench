-- 0001_init: the first schema, including corpus.root/created, meta, source_file,
-- family_alias, engine, sample_engine, evidence_key.engine_id and
-- prevalence.mal_unlabeled. Migrations are forward-only; never edit a
-- migration that has shipped, add a new one.

CREATE TABLE corpus (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,           -- 'malware', 'goodware', 'vt-2026q3'
  polarity TEXT NOT NULL CHECK (polarity IN ('mal','good','unknown')),
  root TEXT NOT NULL,                  -- absolute corpus folder, symlinks resolved
  created INTEGER NOT NULL             -- unix seconds
);

CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);  -- key_grammar=1, store layout version

-- Resumable, cheap re-walks: unchanged path+size+mtime skips hashing.
CREATE TABLE source_file (
  corpus_id INTEGER NOT NULL REFERENCES corpus(id),
  path TEXT NOT NULL,                  -- relative to corpus.root, '/' separators
  size INTEGER NOT NULL,
  mtime_ns INTEGER NOT NULL,
  sample_id INTEGER REFERENCES sample(id),
  status TEXT NOT NULL CHECK (status IN ('ok','skipped','error')),
  detail TEXT,                         -- 'symlink', error text
  PRIMARY KEY (corpus_id, path)
) WITHOUT ROWID;

CREATE TABLE sample (
  id INTEGER PRIMARY KEY,
  sha256 BLOB UNIQUE NOT NULL,
  md5 BLOB, sha1 BLOB, tlsh TEXT,
  size INTEGER NOT NULL,
  format TEXT, arch TEXT, bits INTEGER,
  first_seen INTEGER,                  -- unix seconds, from labels or file mtime
  ingested_gen INTEGER NOT NULL
);

CREATE TABLE corpus_member (
  corpus_id INTEGER REFERENCES corpus(id),
  sample_id INTEGER REFERENCES sample(id),
  source TEXT,                         -- relative path under the corpus root
  os TEXT,                             -- goodware: top-level directory, e.g. 'win11'
  PRIMARY KEY (corpus_id, sample_id)
) WITHOUT ROWID;

CREATE TABLE family (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL            -- normalized, e.g. 'cobaltstrike'
);

CREATE TABLE family_alias (
  alias TEXT PRIMARY KEY,              -- normalized alias, e.g. 'cobaltstrikebeacon'
  family_id INTEGER NOT NULL REFERENCES family(id)
);

CREATE TABLE sample_family (
  sample_id INTEGER REFERENCES sample(id),
  family_id INTEGER REFERENCES family(id),
  confidence REAL DEFAULT 1.0,
  label_source TEXT,                   -- 'labels.csv', 'analyst', 'yara:prod/...'
  PRIMARY KEY (sample_id, family_id)
) WITHOUT ROWID;

-- Engine provenance: the adapter swap procedure reindexes by engine.
CREATE TABLE engine (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,                  -- 'yara-x', 'capa', 'sb-parsers'
  version TEXT NOT NULL,
  UNIQUE (name, version)
);

CREATE TABLE sample_engine (           -- which engine versions have analyzed a sample
  sample_id INTEGER NOT NULL REFERENCES sample(id),
  engine_id INTEGER NOT NULL REFERENCES engine(id),
  gen INTEGER NOT NULL,
  status TEXT NOT NULL,                -- 'ok', 'error', 'unsupported'
  PRIMARY KEY (sample_id, engine_id)
) WITHOUT ROWID;

CREATE TABLE evidence_key (
  id INTEGER PRIMARY KEY,
  key TEXT UNIQUE NOT NULL,            -- 'feature:pe.imphash=f34d...'
  kind INTEGER NOT NULL,               -- frozen Kind integers
  source TEXT NOT NULL,
  engine_id INTEGER REFERENCES engine(id)
);

-- Postings: which samples carry which key. Full for rules and features;
-- strings are never indexed.
CREATE TABLE posting (
  key_id INTEGER NOT NULL,
  sample_id INTEGER NOT NULL,
  PRIMARY KEY (key_id, sample_id)
) WITHOUT ROWID;
CREATE INDEX posting_by_sample ON posting(sample_id, key_id);

CREATE TABLE prevalence (
  key_id INTEGER PRIMARY KEY,
  mal_files INTEGER NOT NULL,
  mal_families INTEGER NOT NULL,
  mal_unlabeled INTEGER NOT NULL DEFAULT 0,  -- malware files with no family
  good_files INTEGER NOT NULL,
  gen INTEGER NOT NULL                 -- index generation that computed it
);

CREATE TABLE ruleset (
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('prod','drafts','imported')),
  path TEXT NOT NULL,
  compiled_hash BLOB                   -- sha256 of compiled rules
);

CREATE TABLE rule (
  id INTEGER PRIMARY KEY,
  ruleset_id INTEGER REFERENCES ruleset(id),
  name TEXT NOT NULL,
  source_hash BLOB NOT NULL,           -- sha256 of normalized rule text
  key_id INTEGER REFERENCES evidence_key(id),
  status TEXT NOT NULL CHECK (status IN ('draft','published')),
  labels_family_id INTEGER REFERENCES family(id), -- set for labeling rules
  UNIQUE (ruleset_id, name)
);

CREATE TABLE generation (
  gen INTEGER PRIMARY KEY,
  started INTEGER, finished INTEGER,
  reason TEXT                          -- 'ingest', 'ruleset prod changed', 'capa rules 9.3'
);

INSERT INTO meta (k, v) VALUES
  ('key_grammar', '1'),                -- evidence key grammar version
  ('store_layout', '1');               -- store/ab/cd/<sha256>
