-- Undo 0008_audit_integrity: drop the TRUNCATE guard, the auditor policy/grants and RLS.
DROP TRIGGER IF EXISTS audit_log_no_truncate ON api.audit_log;
DROP POLICY IF EXISTS auditor_read ON api.audit_log;
DROP POLICY IF EXISTS project_scope ON api.audit_log;
REVOKE SELECT ON api.audit_log FROM rex_auditor;
ALTER TABLE api.audit_log NO FORCE ROW LEVEL SECURITY;
ALTER TABLE api.audit_log DISABLE ROW LEVEL SECURITY;
