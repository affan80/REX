-- rex:no-transaction
-- Undo 0007: drop the unique consumption constraint.
DROP INDEX CONCURRENTLY IF EXISTS api.evidence_permit_unique_idx;
