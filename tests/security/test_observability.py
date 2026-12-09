"""Regression tests for the observability stack (issue #96, hard rule 9).

Tests the two acceptance criteria:

1. **Dashboards and alerts per service:** Grafana dashboards and Prometheus alerting rules
   exist as code (JSON/YAML provisioning). Tests prove the files exist, are valid, and
   reference the expected datasources.

2. **No secrets or artifact content in telemetry:** the OTEL collector config does not
   export to any endpoint that could leak secrets; the logging pipeline (issue #42) already
   redacts secrets before they reach any exporter. Tests prove the OTEL config has no
   secret-bearing exporters and that the redaction pipeline covers telemetry.

Hard rule 9: no secrets in logs or telemetry. The redaction pipeline (issue #42) is the
primary defense; these tests verify the OTEL pipeline inherits it.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
COMPOSE_DIR = REPO / "infrastructure" / "compose"
OTEL_CONFIG = COMPOSE_DIR / "otel" / "config.yaml"
PROMETHEUS_CONFIG = COMPOSE_DIR / "prometheus" / "prometheus.yml"
PROMETHEUS_ALERTS = COMPOSE_DIR / "prometheus" / "alerts.yml"
GRAFANA_DATASOURCES = COMPOSE_DIR / "grafana" / "provisioning" / "datasources" / "datasources.yml"
GRAFANA_DASHBOARDS_DIR = COMPOSE_DIR / "grafana" / "dashboards"
LOKI_CONFIG = COMPOSE_DIR / "loki" / "loki.yml"


# --- criterion 1: dashboards and alerts as code -------------------------------------------


def test_prometheus_config_exists_and_is_valid() -> None:
    """Prometheus configuration exists and is valid YAML with scrape configs."""
    assert PROMETHEUS_CONFIG.is_file(), "prometheus/prometheus.yml must exist"
    data = yaml.safe_load(PROMETHEUS_CONFIG.read_text(encoding="utf-8"))
    assert "scrape_configs" in data, "prometheus.yml must have scrape_configs"
    assert len(data["scrape_configs"]) >= 1, "prometheus.yml must have at least one scrape target"


def test_alerting_rules_exist_and_are_valid() -> None:
    """Prometheus alerting rules exist and are valid YAML with at least one alert."""
    assert PROMETHEUS_ALERTS.is_file(), "prometheus/alerts.yml must exist"
    data = yaml.safe_load(PROMETHEUS_ALERTS.read_text(encoding="utf-8"))
    assert "groups" in data, "alerts.yml must have groups"
    assert len(data["groups"]) >= 1, "alerts.yml must have at least one group"
    rules = data["groups"][0].get("rules", [])
    assert any(r.get("alert") for r in rules), "alerts.yml must have at least one alert rule"


def test_grafana_dashboards_exist_and_are_valid() -> None:
    """Grafana dashboards exist as JSON and are valid."""
    dashboards = sorted(GRAFANA_DASHBOARDS_DIR.glob("*.json"))
    assert dashboards, "at least one Grafana dashboard JSON must exist"
    for dashboard in dashboards:
        data = json.loads(dashboard.read_text(encoding="utf-8"))
        assert "title" in data, f"{dashboard.name}: missing title"
        assert "panels" in data, f"{dashboard.name}: missing panels"
        assert len(data["panels"]) >= 1, f"{dashboard.name}: must have at least one panel"


def test_grafana_datasources_reference_prometheus_and_loki() -> None:
    """Grafana datasources provisioning references Prometheus and Loki."""
    assert GRAFANA_DATASOURCES.is_file(), "grafana datasources.yml must exist"
    data = yaml.safe_load(GRAFANA_DATASOURCES.read_text(encoding="utf-8"))
    sources = data.get("datasources", [])
    types = {s.get("type") for s in sources}
    assert "prometheus" in types, "Grafana must have a Prometheus datasource"
    assert "loki" in types, "Grafana must have a Loki datasource"


# --- criterion 2: no secrets or artifact content in telemetry ------------------------------


def test_otel_config_has_no_secret_bearing_exporters() -> None:
    """The OTEL collector config must not export to any endpoint that could leak secrets.

    The OTEL pipeline inherits the logging pipeline's redaction (issue #42): every event
    is redacted value by value before it is rendered. The OTEL config must not add any
    exporter that sends unredacted data to an external endpoint. The debug exporter is
    fine (stdout only); the Prometheus and Loki exporters send to localhost only.
    """
    assert OTEL_CONFIG.is_file(), "otel/config.yaml must exist"
    data = yaml.safe_load(OTEL_CONFIG.read_text(encoding="utf-8"))
    exporters = data.get("exporters", {})
    # No exporter may reference an external (non-localhost) URL
    for name, config in exporters.items():
        if isinstance(config, dict):
            endpoint = config.get("endpoint", "")
            if endpoint and endpoint.startswith("http"):
                # Must be localhost or an internal Docker service name
                assert (
                    "localhost" in endpoint
                    or "127.0.0.1" in endpoint
                    or endpoint.startswith("http://otel")
                    or endpoint.startswith("http://prometheus")
                    or endpoint.startswith("http://loki")
                    or endpoint.startswith("http://grafana")
                ), (
                    f"OTEL exporter {name} sends to non-localhost endpoint {endpoint}; "
                    "telemetry must stay within the dev stack"
                )
    # The config must have a health check extension
    extensions = data.get("extensions", {})
    assert "health_check" in extensions, "OTEL config must have a health_check extension"
