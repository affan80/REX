-- Audit log for sensitive operations (issue #58, hard rules 3, 8, 9).
-- Append-only: a trigger rejects UPDATE and DELETE on this table.

CREATE TABLE IF NOT EXISTS api.audit_log (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor           TEXT        NOT NULL,
    action          TEXT        NOT NULL,
    project_id      UUID,
    result          TEXT        NOT NULL CHECK (result IN ('allow', 'deny', 'success', 'failure')),
    detail          JSONB,
    correlation_id  UUID
);

-- An index for querying by project (the most common audit query)
CREATE INDEX IF NOT EXISTS idx_audit_log_project_id ON api.audit_log (project_id, occurred_at DESC);

-- An index for querying by action (e.g. "all permit.issue events")
CREATE INDEX IF NOT EXISTS idx_audit_log_action ON api.audit_log (action, occurred_at DESC);

-- An index for querying by actor
CREATE INDEX IF NOT EXISTS idx_audit_log_actor ON api.audit_log (actor, occurred_at DESC);

-- Append-only enforcement: reject UPDATE and DELETE
CREATE OR REPLACE FUNCTION api.audit_log_no_modify() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'api.audit_log is append-only: UPDATE and DELETE are not allowed';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_no_update ON api.audit_log;
CREATE TRIGGER audit_log_no_update
    BEFORE UPDATE ON api.audit_log
    FOR EACH ROW
    EXECUTE FUNCTION api.audit_log_no_modify();

DROP TRIGGER IF EXISTS audit_log_no_delete ON api.audit_log;
CREATE TRIGGER audit_log_no_delete
    BEFORE DELETE ON api.audit_log
    FOR EACH ROW
    EXECUTE FUNCTION api.audit_log_no_modify();
