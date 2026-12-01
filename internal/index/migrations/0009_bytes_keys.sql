-- features/5 reads a module's UTF-16 names as text
-- and its blobs as hex (modschema.BytesClass), so the keys features/4
-- wrote for those paths (dotnet.user_strings=F%00o%00r%00m%001%00, a
-- public key token as escape soup) are never reported again. analyze's
-- posting diff unposts the ones with postings, but a common key has none
-- and would stay forever, frozen beside its decoded successor. They go
-- here, common or not, with everything that names them. sb_bytes_legacy
-- (index.BytesLegacy) keeps a key whose old and new readings agree, and
-- rule keys are never features. Lone rows of these keys hold only a
-- hash; analyze's diff drops them when the sample is analyzed again.
CREATE TEMP TABLE gone (key_id INTEGER PRIMARY KEY);
INSERT INTO temp.gone SELECT ek.id FROM evidence_key ek
  WHERE ek.kind = 2
    AND substr(ek.key, 9, instr(ek.key, '=') - 9) IN (
      'dotnet.assembly_refs.public_key_or_token', 'dotnet.constants', 'dotnet.user_strings',
      'lnk.target_id_list.data', 'pe.resources.language_string', 'pe.resources.name_string',
      'pe.resources.type_string', 'pe.rich_signature.clear_data', 'pe.rich_signature.raw_data')
    AND sb_bytes_legacy(ek.key)
    AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = ek.id);

DELETE FROM posting WHERE key_id IN (SELECT key_id FROM temp.gone);
DELETE FROM prevalence WHERE key_id IN (SELECT key_id FROM temp.gone);
DELETE FROM common_key WHERE key_id IN (SELECT key_id FROM temp.gone);
DELETE FROM dirty_key WHERE key_id IN (SELECT key_id FROM temp.gone);
DELETE FROM key_hash WHERE (h, id) IN (SELECT sb_h64(ek.key), ek.id FROM temp.gone g JOIN evidence_key ek ON ek.id = g.key_id);
DELETE FROM evidence_key WHERE id IN (SELECT key_id FROM temp.gone);
DROP TABLE temp.gone;
