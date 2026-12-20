# REX analysis worker image — one of the sandbox "PC images" (issue #54, ADR-016).
# Build from the repository root:
#   docker build -f workers/analysis/Dockerfile -t rex-analysis-worker .
# The runtime launches it with the hardened argv from rex-worker-runtime (no network,
# read-only rootfs, no capabilities, non-root user, noexec tmpfs) — the image carries
# the analysis tools; the isolation comes from the launcher's argv, never from here.
#
# Base images are pinned by digest (hard rule 14). Python 3.15.2 matches .tool-versions;
# uv 0.13.12 too. Licences: python (PSF-2.0), uv (Apache-2.0 OR MIT), Debian slim base
# (mixed, as for every Debian image), yara (BSD-3-Clause), binwalk (MIT), file (BSD-2-Clause).
FROM ghcr.io/astral-sh/uv:0.13.12@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb AS uv

FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
# The whole workspace is needed to resolve it, but only this worker is installed, from the
# lockfile (--locked fails if it is stale), without dev tools and without editable links.
COPY pyproject.toml uv.lock ./
COPY packages packages
COPY services services
COPY workers workers
RUN uv sync --locked --no-dev --no-editable --package rex-analysis-worker

FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS runtime
# Analysis tools from Debian trixie, versions pinned exactly (hard rule 14; hadolint DL3008).
# radare2 and the heavier tools (Ghidra, JADX, Zeek, TShark-full) get their own per-adapter
# images, decided per adapter (issue #60 note); this is the shared analysis substrate.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binwalk=2.4.3+dfsg1-2+deb13u1 \
        file=1:5.46-5 \
        yara=4.5.2-1 \
    && rm -rf /var/lib/apt/lists/*
# A fixed non-root user: no shell login, nothing writable but /tmp and the output mount.
RUN groupadd --system --gid 10001 rex && useradd --system --uid 10001 --gid rex --no-create-home --shell /usr/sbin/nologin rex
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# The mounts (/rex/input read-only, /rex/output writable) come from the launcher's argv.
USER 10001:10001
# The job arrives as JSON on stdin; results go to /rex/output/result.json and raw tool
# output to stdout for the runtime to hash.
ENTRYPOINT ["python", "-m", "rex_analysis_worker"]
