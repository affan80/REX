# Control-plane services

Trusted services that run on PC 1: `api`, `scheduler`, `ai-gateway`, `integration-service`. No service imports another service's private code; shared types live in `packages/contracts`. Services never parse or execute untrusted artifact content (hard rule 2).

The rules for working here are in [CONTRIBUTING.md](../CONTRIBUTING.md).
