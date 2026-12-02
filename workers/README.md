# Workers

Untrusted-execution workers that run on PC 2 inside sandboxes: `analysis`, `dynamic`, `reverse-engineering`, `validation`. Workers hold no control-plane credentials or signing keys, and all their network traffic goes through PC 3. See the threat model (`docs/security/threat-model.md`, #40).

The rules for working here are in [CONTRIBUTING.md](../CONTRIBUTING.md).
