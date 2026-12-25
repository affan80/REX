"use client";

// ServiceHealth (issue #308): the overview's live health/readiness panel.
//
// States come only from GET /api/health, which observes the API's
// /healthz (process) and /readyz (dependencies) server-side. Loading, the
// per-service states and retries all render here without a page reload; the
// whole panel is a polite live region so asynchronous changes are announced.
// Every non-ready state explains itself without implying the workspace is
// broken, and unknown states claim nothing.

import { useCallback, useEffect, useState } from "react";

import { StateMessage } from "@/components/states/state-message";
import type { ApiObservation, ServiceStatus } from "@/lib/api-health";

const STATE_LABELS: Record<ServiceStatus["kind"], string> = {
  ready: "Ready",
  "not-ready": "Not ready",
  unreachable: "Unreachable",
  unknown: "Unknown",
  unconfigured: "Not configured",
};

function explain(kind: ServiceStatus["kind"], reason?: string): string {
  switch (kind) {
    case "ready":
      return "The endpoint answered with its documented healthy status.";
    case "not-ready":
      return "The API answered 503 not_ready: it is starting, shutting down, or a dependency check is failing.";
    case "unreachable":
      return reason
        ? `The request could not be completed (${reason}); the API state is unknown.`
        : "The request could not be completed; the API state is unknown.";
    case "unknown":
      return "The answer did not match the documented contract, so no status is claimed.";
    case "unconfigured":
      return "No API origin is configured for this deployment, so this state cannot be observed. Nothing is guessed.";
  }
}

const ROWS: Array<{ key: "liveness" | "readiness"; name: string; detail: string }> = [
  { key: "liveness", name: "API process", detail: "GET /healthz — liveness of the API process itself." },
  { key: "readiness", name: "Dependencies", detail: "GET /readyz — dependency checks (database)." },
];

function observedAt(iso: string): string {
  // The observation time is recorded by the observing process, so it is
  // reliable; render it in the viewer's locale.
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleTimeString();
}

function StateRow({ name, detail, status }: { name: string; detail: string; status: ServiceStatus }) {
  return (
    <li className={`health__row health__row--${status.kind}`}>
      <div className="health__row-head">
        <span className="health__name">{name}</span>
        <span className="health__state">{STATE_LABELS[status.kind]}</span>
      </div>
      <p className="health__endpoint">{detail}</p>
      <p className="health__explanation">{explain(status.kind, status.reason)}</p>
      {status.observedAt ? <p className="health__observed">Observed at {observedAt(status.observedAt)}</p> : null}
    </li>
  );
}

export function ServiceHealth() {
  const [observation, setObservation] = useState<ApiObservation | null>(null);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    setFailed(false);
    try {
      const response = await fetch("/api/health", { cache: "no-store" });
      if (!response.ok) {
        setObservation(null);
        setFailed(true);
        return;
      }
      setObservation((await response.json()) as ApiObservation);
    } catch {
      setObservation(null);
      setFailed(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return (
    <div className="health" aria-live="polite">
      {loading && !observation ? (
        <StateMessage kind="loading" />
      ) : failed && !observation ? (
        <StateMessage kind="unknown">
          <button type="button" className="state__retry" onClick={() => void refresh()}>
            Check again
          </button>
        </StateMessage>
      ) : observation ? (
        <>
          <ul className="health__rows">
            {ROWS.map((row) => (
              <StateRow key={row.key} name={row.name} detail={row.detail} status={observation[row.key]} />
            ))}
          </ul>
          <p className="health__actions">
            <button type="button" className="state__retry" onClick={() => void refresh()} disabled={loading}>
              {loading ? "Checking" : "Check again"}
            </button>
          </p>
        </>
      ) : null}
    </div>
  );
}
