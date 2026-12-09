-- Down migration: drop the audit log table and its triggers (issue #58).
-- This is for rollback only; the audit log is append-only in production.

DROP TRIGGER IF EXISTS audit_log_no_delete ON api.audit_log;
DROP TRIGGER IF EXISTS audit_log_no_update ON api.audit_log;
DROP FUNCTION IF EXISTS api.audit_log_no_modify();
DROP TABLE IF EXISTS api.audit_log;
