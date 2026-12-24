-- Audit-log integrity (issues #270 and #246): the append-only trail gets row-level
-- security and a TRUNCATE guard. The UPDATE/DELETE triggers (0002) do not cover
-- TRUNCATE, and the table was the only app table without RLS.

ALTER TABLE api.audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.audit_log FORCE ROW LEVEL SECURITY;

-- Rows are visible/writable only in the project whose scope is set; project-less
-- rows (project_id IS NULL, global events) stay reachable from any scope.
CREATE POLICY project_scope ON api.audit_log
    USING (
        project_id IS NULL
        OR project_id = nullif(current_setting('rex.project_id', true), '')::uuid
    )
    WITH CHECK (
        project_id IS NULL
        OR project_id = nullif(current_setting('rex.project_id', true), '')::uuid
    );

-- A separate audit-visibility role: cross-project READ of the trail only. Deployments
-- grant membership to an auditor's login when audit review is wired; no BYPASSRLS.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'rex_auditor') THEN
        CREATE ROLE rex_auditor NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
END
$$;
GRANT USAGE ON SCHEMA api TO rex_auditor;
GRANT SELECT ON api.audit_log TO rex_auditor;
CREATE POLICY auditor_read ON api.audit_log FOR SELECT TO rex_auditor USING (true);

-- TRUNCATE is not an UPDATE or a DELETE: without this trigger, one TRUNCATE wiped the
-- whole trail while the tamper-evidence story looked intact (issue #246). The
-- application role gets no TRUNCATE privilege anyway (0006 grants SELECT, INSERT).
DROP TRIGGER IF EXISTS audit_log_no_truncate ON api.audit_log;
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON api.audit_log
    FOR EACH STATEMENT
    EXECUTE FUNCTION api.audit_log_no_modify();
