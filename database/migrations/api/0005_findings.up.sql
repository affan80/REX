CREATE TABLE IF NOT EXISTS api.findings (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id UUID NOT NULL UNIQUE,
    project_id UUID NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'confirmed', 'dismissed', 'reported')),
    evidence_id UUID REFERENCES api.evidence(evidence_id),
    tool_name TEXT,
    ai_suggestion BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE api.findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.findings FORCE ROW LEVEL SECURITY;
CREATE POLICY project_scope ON api.findings
    USING (project_id = nullif(current_setting('rex.project_id', true), '')::uuid)
    WITH CHECK (project_id = nullif(current_setting('rex.project_id', true), '')::uuid);
CREATE INDEX IF NOT EXISTS findings_project_idx ON api.findings (project_id, severity, created_at DESC);
CREATE INDEX IF NOT EXISTS findings_evidence_idx ON api.findings (evidence_id);
