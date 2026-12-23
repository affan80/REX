# REX API reference service image (#134). Build from the repository root:
#   docker build -f services/api/Dockerfile -t rex-api .
# Base images are pinned by digest (hard rule 14). Python 3.15.2 matches .tool-versions; uv 0.13.12 too.
# Licences: python (PSF-2.0), uv (Apache-2.0 OR MIT), Debian slim base (mixed, as for every Debian image).

FROM ghcr.io/astral-sh/uv:0.13.12@sha256:9a080616fc96583cc7014041433121eec66b0e00d255a25b4d9ba81397716fbb AS uv

FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
# The whole workspace is needed to resolve it, but only this service and its dependencies are installed, from the
# lockfile (--locked fails if it is stale), without dev tools and without editable links to /src.
COPY pyproject.toml uv.lock ./
COPY packages packages
COPY services services
# The workspace members include the workers (#54): the resolution needs their manifests.
COPY workers workers
RUN uv sync --locked --no-dev --no-editable --package rex-api

FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS runtime
# A fixed non-root user: no shell login, no home directory contents, nothing writable but /tmp.
RUN groupadd --system --gid 10001 rex && useradd --system --uid 10001 --gid rex --no-create-home --shell /usr/sbin/nologin rex
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
EXPOSE 8000
# /healthz needs no database, so a database outage marks the pod not ready (/readyz), not dead.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status == 200 else 1)"]
CMD ["uvicorn", "--factory", "rex_api.main:create", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
