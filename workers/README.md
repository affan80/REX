# Workers

Untrusted-execution workers that run on PC 2 inside sandboxes: `analysis`, `dynamic`, `reverse-engineering`, `validation`. Workers hold no control-plane credentials or signing keys, and all their network traffic goes through PC 3. See the threat model (`docs/security/threat-model.md`, #40).

The rules for working here are in [CONTRIBUTING.md](../CONTRIBUTING.md).

## The sandbox model (issue #54, ADR-016)

Hostile samples execute only inside a hardened Docker sandbox, launched by `packages/worker-runtime`
(`rex-worker-runtime`). The isolation is an argv, built as data and asserted by tests:

- `--network none` — the sandbox has no network at all. The runtime relays results over the internal
  broker (#53); outbound traffic, when an analysis needs it, goes through the PC 3 gateway (#56).
- `--read-only` rootfs; the only writable places are `/tmp` (a noexec, nosuid, size-limited tmpfs) and the
  per-run output mount (`/rex/output`).
- `--cap-drop ALL`, `no-new-privileges`, fixed non-root user (65532), pid/memory/cpu limits and a
  wall-clock timeout capped by the remaining permit lifetime (#55).
- The sandbox environment is an allowlist of five job fields (`REX_JOB_ID`, `REX_PROJECT_ID`,
  `REX_ARTIFACT_SHA256`, `REX_SANDBOX_INPUT`, `REX_SANDBOX_OUTPUT`) — there is no parameter by which a
  token, a key or broker credentials could reach the sandbox.

The flow of one job: the runtime verifies the job's PASETO v4.public execution permit (#55), binds every
claim to the job (project, artifact hash, worker kind, target for validation), launches the sandbox, hashes
the raw tool output (rule 1: output is data, only the hash leaves the runtime) and publishes
`rex.job.result.v1`. A refused job never reaches the launcher and publishes `rex.job.refused.v1`.

## The images ("PC images")

Each folder here is one worker image, built, Trivy-scanned and cosign-signed in CI
(`.github/workflows/containers.yml`). Base images are pinned by digest (hard rule 14).

- `analysis` — the shared analysis substrate (`python:3.15.2-slim`, entrypoint `rex_analysis_worker`):
  `yara`, `binwalk`, `file`, pinned to the exact Debian trixie versions. Heavier tools (radare2, Ghidra,
  JADX, Zeek, TShark-full) get their own per-adapter images, decided per adapter (issue #60). It also
  carries `rex-identify` — the byte-identification entrypoint of #51, whose magic table
  (`rex_analysis_worker/identify.py`) is versioned and cites each format's own spec.
- `dynamic`, `reverse-engineering`, `validation` — populated by their issues (#73–#75, #94, #95).

## Content identification (issue #51)

Identification is the second half of hard rule 4: a file is what its bytes say it is. `rex-identify` runs
**inside the sandbox only**, reachable only as a `WorkerRuntime` `analysis` job (`argv: ["rex-identify",
"/rex/input"]`) with the artifact mounted read-only; a valid execution permit is required like for every
other job. The verdict carries the canonical extensions of the identified format and
`extension_matches` — the file's own extension is visible but never authoritative, and the mislabelled
fixture matrix in `tests/security/test_content_identification.py` enforces that in CI. The magic table is
pure standard-library Python with no subprocess and no network, so identification cannot parse or execute
the sample (rule 2).

## Safe archive extraction (issue #52, ADR-0017)

`rex-extract` unpacks archives for deeper analysis **inside the sandbox**, under the ADR-0017 defaults —
the merged `ToolLimits` values from #60 (depth 10, count 10 000, expanded size 2 GiB, ratio 100,
time 300 s) plus unconditional path and link rules:

- member paths are normalised; absolute paths, `..` components and any escape of the extraction root are
  rejected before anything is written (rule 5);
- symlink and hardlink entries are rejected and never materialised;
- nested archives expand recursively up to the depth cap; deeper ones stay packed and are recorded;
- the extraction root is the sandbox tmpfs (`/tmp/rex-extract`), sized by `SandboxLimits.tmpfs_mb` —
  never the artifact mount, never anything host-visible; only the structured verdicts leave the sandbox.

`tests/security/test_extraction.py` (the file the threat model reserves for rule 5) rejects the shared
hostile fixtures — zip bomb, traversal, symlink — and, where Docker exists, runs the extractor inside a
real sandbox. ADR-0017 is `proposed`: per the build plan, #10 sits in the `later` tier and the owner
ratifies the defaults.

## Escape-attempt regression

`tests/security/test_worker_sandbox.py` attacks the sandbox the way the threat model names: filesystem
(write `/etc`, write outside the output mount, read an unmounted host path), network (sockets, DNS) and
process (setuid, mount, unshare, exec from `/tmp`). Every attempt must fail. The tests run wherever Docker
exists — the quality-gate and integration jobs set `REX_DOCKER_TESTS=1` — and the argv-level hardening is
asserted without Docker too, so a dropped flag fails CI even without the runtime.
