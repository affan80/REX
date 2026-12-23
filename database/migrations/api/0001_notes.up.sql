-- Reference resource for the service baseline (#134): project-scoped notes under row-level security (rule 10).
-- `rex_api` is a group role with no login. A deployment makes its login role a member; that role must not own
-- this table and must not have BYPASSRLS (ADR-0004).
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'rex_api') THEN
        CREATE ROLE rex_api NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
END
$$;

CREATE TABLE api.notes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL,
    body text NOT NULL CONSTRAINT notes_body_length CHECK (char_length(body) BETWEEN 1 AND 2000),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX notes_project_created_idx ON api.notes (project_id, created_at, id);

ALTER TABLE api.notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.notes FORCE ROW LEVEL SECURITY;

CREATE POLICY project_scope ON api.notes
    USING (project_id = nullif(current_setting('rex.project_id', true), '')::uuid)
    WITH CHECK (project_id = nullif(current_setting('rex.project_id', true), '')::uuid);

GRANT USAGE ON SCHEMA api TO rex_api;
GRANT SELECT, INSERT ON api.notes TO rex_api;
