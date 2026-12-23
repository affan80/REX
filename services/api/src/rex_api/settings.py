"""Settings of the API service, read from `REX_*` environment variables."""

from __future__ import annotations

from pydantic import SecretStr
from rex_shared_config import RexSettings
from sqlalchemy import URL


class ApiSettings(RexSettings):
    service_name: str = "rex-api"
    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    postgres_user: str = "rex_api_login"
    postgres_password: SecretStr = SecretStr("")
    postgres_db: str = "rex"
    # Issue #247: when enabled, the readiness probe fails (so the container never goes
    # healthy) if the configured database role is superuser or BYPASSRLS — either flag
    # short-circuits every FORCE RLS policy. Production (k3s) sets this to 1; the dev
    # compose stack connects as the bootstrap owner for migrations and stays off.
    require_unprivileged_db_role: bool = False

    @property
    def database_url(self) -> URL:
        """Built as a URL object so a password with special characters needs no escaping."""
        return URL.create(
            "postgresql+asyncpg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )
