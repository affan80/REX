-- The grant matrix for the documented least-privilege deployment role (issue #265).
-- Migrations 0002/0003/0004/0005 created tables without granting them to `rex_api`, so a
-- correctly-provisioned login role (a member of `rex_api`, no BYPASSRLS — exactly what
-- docs/operations/k3s-install.md prescribes) got "permission denied" 500s on the evidence
-- routes and could not write findings, project memory, or audit records.
--
-- SELECT/INSERT on evidence (append-only usage), SELECT/INSERT/UPDATE on findings and
-- project memory (status transitions), INSERT+SELECT on audit_log (append-only writes by
-- the authz wrapper), and sequence USAGE for the identity columns.

GRANT SELECT, INSERT ON api.evidence TO rex_api;
GRANT SELECT, INSERT, UPDATE ON api.findings TO rex_api;
GRANT SELECT, INSERT, UPDATE ON api.project_memory TO rex_api;
GRANT SELECT, INSERT ON api.audit_log TO rex_api;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA api TO rex_api;
