-- Down migration: drop the audit log table and its triggers (issue #58).
-- This is for rollback only; the audit log is append-only in production.

DROP TRIGGER IF EXISTS audit_log_no_delete ON api.audit_log;
DROP TRIGGER IF EXISTS audit_log_no_update ON api.audit_log;
-- The trigger function is dropped automatically when the table is dropped,
-- because it is only used by these triggers. Drop the table first, then
-- clean up the function if it still exists.
DROP TABLE IF EXISTS api.audit_log;
