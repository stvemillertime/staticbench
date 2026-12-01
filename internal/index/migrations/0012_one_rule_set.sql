-- There is one rule set, prod. A folder beside it was
-- a set of its own (rulesets/<name>, or ui.toml's [[rule_folder]]),
-- indexed in an engine slot of its own (yara-x.<set>) when it was
-- re-indexed. Those sets are imported into prod now, and what the index
-- kept of them goes: their ruleset and rule rows, their yara:<set>/<rule>
-- keys with postings and prevalence, their slots with every run, and
-- their indexed_config meta. The key grammar does not change.
--
-- drafts stays as where a rule in progress is saved: its ruleset and
-- rule rows and its keys are kept. Nothing indexes it any more (its
-- slot, yara-x.drafts, goes with the others), so its postings and
-- prevalence would only go stale: they go too, and it reads as never
-- indexed.

-- The rule keys that lose their postings: every YARA-X key (kind 0) that
-- is not prod's. gone marks the ones whose set is gone, which lose the
-- key as well. A key whose ruleset row was dropped earlier counts.
CREATE TEMP TABLE unposted (key_id INTEGER PRIMARY KEY, gone INTEGER NOT NULL);
INSERT INTO temp.unposted SELECT id, source <> 'drafts' FROM evidence_key WHERE kind = 0 AND source <> 'prod';

DELETE FROM posting WHERE key_id IN (SELECT key_id FROM temp.unposted);
DELETE FROM prevalence WHERE key_id IN (SELECT key_id FROM temp.unposted);
DELETE FROM common_key WHERE key_id IN (SELECT key_id FROM temp.unposted);
DELETE FROM dirty_key WHERE key_id IN (SELECT key_id FROM temp.unposted);

DELETE FROM rule WHERE ruleset_id IN (SELECT id FROM ruleset WHERE name NOT IN ('prod', 'drafts'))
  OR key_id IN (SELECT key_id FROM temp.unposted WHERE gone);
DELETE FROM ruleset WHERE name NOT IN ('prod', 'drafts');
DELETE FROM key_hash WHERE (h, id) IN (SELECT sb_h64(ek.key), ek.id FROM temp.unposted u JOIN evidence_key ek ON ek.id = u.key_id WHERE u.gone);
DELETE FROM evidence_key WHERE id IN (SELECT key_id FROM temp.unposted WHERE gone);
DROP TABLE temp.unposted;

UPDATE rule SET indexed_hash = NULL WHERE ruleset_id = (SELECT id FROM ruleset WHERE name = 'drafts');
UPDATE ruleset SET indexed_at = NULL WHERE name = 'drafts';

-- The slots of the sets: yara-x.<set>. yara-x itself is prod's.
DELETE FROM sample_engine WHERE engine_id IN (SELECT id FROM engine WHERE substr(slot, 1, 7) = 'yara-x.');
UPDATE evidence_key SET engine_id = NULL WHERE engine_id IN (SELECT id FROM engine WHERE substr(slot, 1, 7) = 'yara-x.');
DELETE FROM engine WHERE substr(slot, 1, 7) = 'yara-x.';

DELETE FROM meta WHERE substr(k, 1, 15) = 'indexed_config:' AND k <> 'indexed_config:prod';
