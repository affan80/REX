"""Tests for rex_shared_config.settings (issue #42): typed settings from env vars and secret files."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import Field, SecretStr, ValidationError
from rex_shared_config import RexSettings, validation_errors


class ServiceSettings(RexSettings):
    port: int = 8000
    api_token: SecretStr
    db_password: SecretStr = Field(min_length=12)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    for name in list(os.environ):
        if name.startswith("REX_"):
            monkeypatch.delenv(name)


def good_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REX_API_TOKEN", "t" * 30)
    monkeypatch.setenv("REX_DB_PASSWORD", "p" * 20)


def test_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    good_env(monkeypatch)
    settings = ServiceSettings()
    assert settings.environment == "dev"
    assert settings.log_level == "INFO"
    assert settings.service_name == "rex"
    assert settings.port == 8000


def test_values_come_from_the_environment_and_are_typed(monkeypatch: pytest.MonkeyPatch) -> None:
    good_env(monkeypatch)
    monkeypatch.setenv("REX_PORT", "9090")
    monkeypatch.setenv("REX_ENVIRONMENT", "prod")
    monkeypatch.setenv("REX_LOG_LEVEL", "debug")
    settings = ServiceSettings()
    assert settings.port == 9090 and isinstance(settings.port, int)
    assert settings.environment == "prod"
    assert settings.log_level == "DEBUG"


def test_only_variables_with_the_rex_prefix_are_read(monkeypatch: pytest.MonkeyPatch) -> None:
    good_env(monkeypatch)
    monkeypatch.setenv("PORT", "1234")
    monkeypatch.setenv("ENVIRONMENT", "prod")
    settings = ServiceSettings()
    assert settings.port == 8000 and settings.environment == "dev"


@pytest.mark.parametrize(
    ("name", "value"), [("REX_PORT", "abc"), ("REX_ENVIRONMENT", "staging-ish"), ("REX_LOG_LEVEL", "LOUD")]
)
def test_invalid_values_fail_at_startup(monkeypatch: pytest.MonkeyPatch, name: str, value: str) -> None:
    good_env(monkeypatch)
    monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError):
        ServiceSettings()


def test_a_missing_required_secret_fails_and_names_the_field() -> None:
    with pytest.raises(ValidationError) as caught:
        ServiceSettings()
    assert "api_token" in str(caught.value)


def test_secrets_never_show_in_repr_str_or_dumps(monkeypatch: pytest.MonkeyPatch) -> None:
    good_env(monkeypatch)
    settings = ServiceSettings()
    for text in (repr(settings), str(settings), settings.model_dump_json(), str(settings.model_dump())):
        assert "t" * 30 not in text and "p" * 20 not in text
    assert settings.api_token.get_secret_value() == "t" * 30


def test_validation_errors_never_echo_a_secret_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REX_API_TOKEN", "t" * 30)
    monkeypatch.setenv("REX_DB_PASSWORD", "tiny-secret")  # 11 characters: shorter than the minimum of 12
    with pytest.raises(ValidationError) as caught:
        ServiceSettings()
    assert "tiny-secret" not in str(caught.value)
    assert "tiny-secret" not in repr(validation_errors(caught.value))
    assert validation_errors(caught.value)[0]["loc"] == ("db_password",)


def test_secrets_come_from_files_one_file_per_field(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "api_token").write_text("file-token-" + "x" * 20 + "\n", encoding="utf-8")
    (tmp_path / "db_password").write_text("file-password-" + "y" * 20 + "\n", encoding="utf-8")
    monkeypatch.setenv("REX_SECRETS_DIR", str(tmp_path))
    settings = ServiceSettings()
    assert settings.api_token.get_secret_value() == "file-token-" + "x" * 20, "the trailing newline must be stripped"
    assert settings.db_password.get_secret_value() == "file-password-" + "y" * 20


def test_environment_wins_over_secret_files(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "api_token").write_text("from-file-" + "x" * 20, encoding="utf-8")
    (tmp_path / "db_password").write_text("p" * 20, encoding="utf-8")
    monkeypatch.setenv("REX_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("REX_API_TOKEN", "from-env-" + "z" * 20)
    assert ServiceSettings().api_token.get_secret_value() == "from-env-" + "z" * 20


def test_a_secrets_dir_that_does_not_exist_is_an_error_not_a_silent_skip(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    good_env(monkeypatch)
    monkeypatch.setenv("REX_SECRETS_DIR", str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="REX_SECRETS_DIR"):
        ServiceSettings()


def test_settings_are_immutable(monkeypatch: pytest.MonkeyPatch) -> None:
    good_env(monkeypatch)
    settings = ServiceSettings()
    with pytest.raises(ValidationError):
        settings.port = 1  # type: ignore[misc]
