-- rex:no-transaction
-- The permit's jti is single-use (issue #263, ADR-0010 condition 5): the evidence
-- service consumes it by binding the signed record to the permit that produced it.
-- The old index was non-unique, so a replayed permit could sign a second evidence
-- row. This makes the consumption enforceable by the database itself. The redundant
-- non-unique index drops in a later migration (0009).
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS api.evidence_permit_unique_idx ON api.evidence (permit_jti);
