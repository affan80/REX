-- The audit trail's target (issue #344): every record names what it acted on —
-- the artifact id of an ingest, the subject of a membership change, the invitation
-- id of a revocation, the permit jti of an issuance — as a first-class column next
-- to actor, action, project, outcome, correlation id and timestamp. Nullable:
-- decisions and project-scoped outcomes name their project in project_id.

ALTER TABLE api.audit_log ADD COLUMN IF NOT EXISTS target TEXT;
