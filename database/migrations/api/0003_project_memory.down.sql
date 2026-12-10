-- Down migration: drop the project memory table (issue #82).
DROP TABLE IF EXISTS api.project_memory;
