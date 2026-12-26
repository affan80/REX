-- Membership, roles and invitations (issue #343). Roles are the policy engine's
-- vocabulary (ADR-0009: viewer/analyst/owner, per project — never a global hierarchy).
-- `rex_api` is the group role (ADR-0004); a deployment's login role is a member of it
-- and owns neither table nor holds BYPASSRLS.
CREATE TABLE api.memberships (
    project_id uuid NOT NULL REFERENCES api.projects (id) ON DELETE CASCADE,
    subject text NOT NULL CONSTRAINT memberships_subject_length CHECK (char_length(subject) BETWEEN 1 AND 128),
    role text NOT NULL CONSTRAINT memberships_role CHECK (role IN ('viewer', 'analyst', 'owner')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, subject)
);

CREATE TABLE api.invitations (
    invitation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES api.projects (id) ON DELETE CASCADE,
    subject text NOT NULL CONSTRAINT invitations_subject_length CHECK (char_length(subject) BETWEEN 1 AND 128),
    role text NOT NULL CONSTRAINT invitations_role CHECK (role IN ('viewer', 'analyst')),
    invited_by text NOT NULL CONSTRAINT invitations_invited_by CHECK (char_length(invited_by) BETWEEN 1 AND 128),
    expires_at timestamptz NOT NULL,
    accepted_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT invitations_one_time CHECK (accepted_at IS NULL OR revoked_at IS NULL)
);

CREATE INDEX memberships_subject_idx ON api.memberships (subject, project_id);
CREATE INDEX invitations_project_idx ON api.invitations (project_id, created_at);

ALTER TABLE api.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE api.invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE api.invitations FORCE ROW LEVEL SECURITY;

-- A row is visible when it belongs to the caller (rex.subject — a member sees their own
-- memberships everywhere; the invited subject sees the invitation addressed to them),
-- when the request scoped itself to the project (rex.project_id), or when the row is in
-- the caller's authorized visibility set (rex.projects_visible, #345). Unset settings
-- yield no rows: fail closed.
CREATE POLICY project_scope ON api.memberships
    USING (
        subject = nullif(current_setting('rex.subject', true), '')
        OR project_id = nullif(current_setting('rex.project_id', true), '')::uuid
        OR project_id = ANY(string_to_array(nullif(current_setting('rex.projects_visible', true), ''), ',')::uuid[])
    )
    WITH CHECK (
        subject = nullif(current_setting('rex.subject', true), '')
        OR project_id = nullif(current_setting('rex.project_id', true), '')::uuid
        OR project_id = ANY(string_to_array(nullif(current_setting('rex.projects_visible', true), ''), ',')::uuid[])
    );

CREATE POLICY project_scope ON api.invitations
    USING (
        subject = nullif(current_setting('rex.subject', true), '')
        OR project_id = nullif(current_setting('rex.project_id', true), '')::uuid
        OR project_id = ANY(string_to_array(nullif(current_setting('rex.projects_visible', true), ''), ',')::uuid[])
    )
    WITH CHECK (
        subject = nullif(current_setting('rex.subject', true), '')
        OR project_id = nullif(current_setting('rex.project_id', true), '')::uuid
        OR project_id = ANY(string_to_array(nullif(current_setting('rex.projects_visible', true), ''), ',')::uuid[])
    );

-- Membership removal is a real DELETE (access must end immediately); invitations
-- are never deleted — revocation is a revoked_at UPDATE.
GRANT SELECT, INSERT, UPDATE, DELETE ON api.memberships TO rex_api;
GRANT SELECT, INSERT, UPDATE ON api.invitations TO rex_api;

-- Projects created before #343 had an owner_subject but no membership row: the
-- ownership becomes a real membership row so the role gate is the single source.
INSERT INTO api.memberships (project_id, subject, role)
SELECT id, owner_subject, 'owner' FROM api.projects
ON CONFLICT (project_id, subject) DO NOTHING;
