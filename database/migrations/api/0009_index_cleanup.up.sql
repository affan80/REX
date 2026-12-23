-- rex:no-transaction
-- The non-unique permit_jti index is redundant since 0007's unique index and costs
-- write amplification on the append-only evidence table (issue #263 follow-up).
DROP INDEX CONCURRENTLY IF EXISTS api.evidence_permit_idx;
