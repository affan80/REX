# Credential rotation and revocation

Every REX credential is generated on the machine that deploys it, lives only in the
git-ignored `.env` (dev) or a cluster secret (K3s, ADR-0015), and is never committed,
printed or logged. This page is the rotation and revocation workflow for each class of
credential (issue #344). The one overriding rule: **a credential that has left the
machine is public** — rotate it first, then investigate (`docs/security/secret-scanning.md`).

Rotation is a restart, not a ceremony: every service reads its credential at startup,
so "rotate" means "write the new value where the service reads it, restart the
service, verify the old value is refused". Revocation is the same act with the
service that held the old value left out.

## What rotates, where it lives

| Credential | Lives in (dev) | Lives in (K3s) | Consumer | Rotation act |
|---|---|---|---|---|
| NATS per-service passwords (`rex-api`, `rex-scheduler`, `rex-worker`) | `.env` (`REX_NATS_PASSWORD_*`) | Secret `rex-nats` | the broker clients | new password in the config source → restart the broker and its clients |
| Postgres login passwords (`rex`, `rex_api_login`, per-service logins) | `.env` / the boot scripts | Secret `rex-postgres-api`, per-service secrets | the API, the scheduler, the worker | `ALTER ROLE ... PASSWORD` → restart the consumers |
| S3 access/secret keys | `.env` (`REX_S3_*`) | Secret `rex-s3` | the API's storage client, the workers | new keys at the object store → restart the consumers |
| Session sealing secret (`REX_SESSION_SECRET`) | `.env` / web deployment | Secret for the web app | the web app | new 32+ byte value → restart the web app (all sessions seal/unseal with the same secret; a new secret invalidates every cookie — that is the revocation path for sessions too) |
| Evidence signing keys | generated per deployment | PC 1 secret | the evidence signer | key-epoch rotation (#261/#263 ADR-0025); outside this page's scope |

## NATS: rotation and revocation

The four credentials are declared in `infrastructure/compose/nats/nats.conf` as
`$NATS_PASSWORD*` placeholders and rendered from the environment at startup
(issue #267: one identity per service, disjoint subject permissions — the server
enforces who may publish or subscribe what).

Rotate (dev):

1. `python3 scripts/dev_stack.py env` regenerates any missing value in `.env`; to force
   a new value, edit `.env` (the file is git-ignored, mode 0600).
2. Restart the stack: the broker re-reads the config; every client re-reads `.env`.
3. Verify: the old password is refused at connect (`Authorization Violation`), the new
   one connects. `tests/security/test_service_identities.py::test_rotation_replaces_the_worker_credential`
   exercises exactly this against the repository's own config.

Revoke one identity: change that identity's password (or remove its user block) in the
config source and restart. The server refuses the old credential the moment it comes
back up; nothing in application code needs to change.

Rotate (K3s): regenerate the value in Secret `rex-nats` and roll the broker
StatefulSet plus the services that mount it. The same verification applies.

## Postgres: login roles

The group role `rex_api` (created by migration 0006) owns the grant matrix; the
logins are separate identities that are members of it. Distinct logins per service
mean a leaked scheduler credential is identifiable in `pg_stat_activity` and
revocable without touching the API's credential:

```sql
-- rotate one service's login
ALTER ROLE rex_api_login PASSWORD '<newly generated>';
-- revoke a service entirely (its login stops working; data is untouched)
REVOKE rex_api FROM rex_scheduler_login;   -- or DROP ROLE rex_scheduler_login;
```

K3s prescriptions: the API's login is `rex_api_login` (k3s-install.md); give the
scheduler and worker their own logins (`rex_scheduler_login`, `rex_worker_login`) as
members of `rex_api` — least privilege comes from the group role's grants, identity
comes from the distinct logins. Never connect a service as the table owner, and never
grant BYPASSRLS or superuser to a login (issue #247: the API refuses to go healthy on
either flag).

## S3 keys and the session secret

Rotate the same way: generate the new value where the consumer reads it, restart,
verify the old value is refused. The session secret has one extra consequence worth
naming: changing it invalidates every existing browser session (each cookie is a JWE
sealed with it), which is also the fastest way to force a fleet-wide re-login.

## What never happens

- No credential in git, docs, tests, logs or issue text (rule 9; gitleaks scans the
  history on every push, and the pre-commit hook scans staged files).
- Tests generate their own credentials at runtime and print nothing
  (`tests/security/test_service_identities.py` is the worked example).
- A leaked credential is never "deleted quietly": rotate first, revoke the old value,
  then record the incident.
