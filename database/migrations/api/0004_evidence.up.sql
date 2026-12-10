-- Evidence core: signed, append-only records (issue #57, hard rules 8, 11).
CREATE TABLE IF NOT EXISTS api.evidence (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    evidence_id UUID NOT NULL UNIQUE,
    project_id UUID NOT NULL,
    permit_jti UUID NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    result_hash TEXT NOT NULL,
    signed_at BIGINT NOT NULL,
    signature BYTEA NOT NULL,
    signer_kid TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE api.evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY project_scope ON api.evidence
    USING (project_id = nullif(current_setting('rex.project_id', true), '')::uuid)
    WITH CHECK (project_id = nullif(current_setting('rex.project_id', true), '')::uuid);
CREATE INDEX IF NOT EXISTS evidence_project_idx ON api.evidence (project_id, signed_at DESC);
CREATE INDEX IF NOT EXISTS evidence_permit_idx ON api.evidence (permit_jti);
