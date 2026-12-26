-- Project directory (issue #345): the authoritative project registry behind the CRUD and
-- lifecycle routes. `rex_api` is the group role with no login (ADR-0004); a deployment's
-- login role must be a member of it and must not own this table nor hold BYPASSRLS.
CREATE TABLE api.projects (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CONSTRAINT projects_name_length CHECK (char_length(name) BETWEEN 1 AND 200),
    description text NOT NULL DEFAULT '' CONSTRAINT projects_description_length CHECK (char_length(description) <= 2000),
    state text NOT NULL DEFAULT 'active' CONSTRAINT projects_state CHECK (state IN ('active', 'archived')),
    owner_subject text NOT NULL CONSTRAINT projects_owner_subject CHECK (char_length(owner_subject) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX projects_created_idx ON api.projects (created_at, id);

ALTER TABLE api.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.projects FORCE ROW LEVEL SECURITY;

-- A row is visible when the request scoped itself to this exact project (rex.project_id,
-- the existing per-request scope every project route sets) or when the row is in the
-- caller's authorized visibility set (rex.projects_visible, set server-side from the
-- authorizer decision — never from client input). Unset settings yield no rows: fail closed.
CREATE POLICY project_scope ON api.projects
    USING (
        id = nullif(current_setting('rex.project_id', true), '')::uuid
        OR id = ANY(string_to_array(nullif(current_setting('rex.projects_visible', true), ''), ',')::uuid[])
    )
    WITH CHECK (
        id = nullif(current_setting('rex.project_id', true), '')::uuid
        OR id = ANY(string_to_array(nullif(current_setting('rex.projects_visible', true), ''), ',')::uuid[])
    );

-- Lifecycle is archive-only (issue #345): no DELETE grant and no restore path exist yet.
GRANT SELECT, INSERT, UPDATE ON api.projects TO rex_api;
