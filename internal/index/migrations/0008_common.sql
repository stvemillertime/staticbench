-- sb:compact
-- A feature key of the features slot that more than
-- 10,000 samples carry is common (index.CommonCap). Its prevalence row is
-- kept, frozen at the counts it had, and its postings go: a list of 136,000
-- PEs that carry pe.is_pe=true is not worth 27 bytes a row. A common key is
-- never posted, queued or recomputed again (PostMany, MarkDirty and the
-- recompute statements skip common_key). On the real index of Nov 21 2026
-- this is 1,150 keys and 30.4M of 117.6M postings.
CREATE TABLE common_key (key_id INTEGER PRIMARY KEY);

INSERT INTO common_key (key_id)
SELECT p.key_id FROM posting p JOIN evidence_key ek ON ek.id = p.key_id
  WHERE ek.kind = 2 AND substr(ek.key, 1, 15) <> 'feature:plugin.'
    AND NOT EXISTS (SELECT 1 FROM rule r WHERE r.key_id = ek.id)
    AND EXISTS (SELECT 1 FROM prevalence pv WHERE pv.key_id = ek.id)
  GROUP BY p.key_id HAVING count(*) > 10000 ORDER BY 1;

DELETE FROM posting WHERE key_id IN (SELECT key_id FROM common_key);
DELETE FROM dirty_key WHERE key_id IN (SELECT key_id FROM common_key);
