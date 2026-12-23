-- Undo 0007: restore the non-unique index and drop the unique one.

-- rex:no-transaction
DROP INDEX CONCURRENTLY IF EXISTS api.evidence_permit_unique_idx;

-- rex:no-transaction
CREATE INDEX CONCURRENTLY IF NOT EXISTS api.evidence_permit_idx ON api.evidence (permit_jti);
