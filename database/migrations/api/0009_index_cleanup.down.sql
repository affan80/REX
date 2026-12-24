-- rex:no-transaction
-- Undo 0009: restore the non-unique lookup index. CREATE INDEX does not take a
-- schema-qualified name — the index lands in the table's schema (api).
CREATE INDEX CONCURRENTLY IF NOT EXISTS evidence_permit_idx ON api.evidence (permit_jti);
