-- rex:no-transaction
-- Undo 0009: restore the non-unique lookup index.
CREATE INDEX CONCURRENTLY IF NOT EXISTS api.evidence_permit_idx ON api.evidence (permit_jti);
