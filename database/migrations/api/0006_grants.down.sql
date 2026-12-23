-- Undo 0006_grants (issue #265): drop the table and sequence grants.
REVOKE SELECT, INSERT ON api.evidence FROM rex_api;
REVOKE SELECT, INSERT, UPDATE ON api.findings FROM rex_api;
REVOKE SELECT, INSERT, UPDATE ON api.project_memory FROM rex_api;
REVOKE SELECT, INSERT ON api.audit_log FROM rex_api;
REVOKE USAGE, SELECT ON ALL SEQUENCES IN SCHEMA api FROM rex_api;
