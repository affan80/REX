"use client";

// UploadPanel (issue #310): accessible file selection + drag-and-drop, client
// size guidance, streaming to the same-origin relay, honest progress (no
// invented percentages — the transport cannot measure the wire), safe
// cancellation, and a result view that shows artifact ID, SHA-256 and size.
// Artifact contents are never parsed, previewed or executed here; the
// filename is data, rendered as text.

import { useCallback, useEffect, useRef, useState } from "react";

import {
  MAX_UPLOAD_BYTES,
  type BrowserUploadResult,
  classifyUploadOutcome,
  formatBytes,
  sizeGuidance,
  uploadOutcomeView,
  type UploadOutcome,
} from "@/lib/artifact-upload";
import { UploadReceipt } from "@/components/artifacts/upload-receipt";

type Phase =
  | { kind: "idle" }
  | { kind: "ready"; file: File }
  | { kind: "streaming"; file: File }
  | { kind: "stored"; result: BrowserUploadResult; name: string; mimeType?: string }
  | { kind: "failed"; outcome: Exclude<UploadOutcome, "stored"> };

function uuid(): string {
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  throw new Error("secure context required for artifact identity");
}

export function UploadPanel({ projectId }: { projectId: string }) {
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const [guidance, setGuidance] = useState<string | null>(null);
  const abort = useRef<AbortController | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    return () => abort.current?.abort();
  }, []);

  const startUpload = useCallback(
    async (file: File) => {
      const artifactId = uuid();
      const controller = new AbortController();
      abort.current = controller;
      setPhase({ kind: "streaming", file });
      try {
        const params = new URLSearchParams({ artifact_id: artifactId, filename: file.name });
        const response = await fetch(`/api/projects/${projectId}/artifacts?${params.toString()}`, {
          method: "POST",
          headers: { "content-type": "application/octet-stream" },
          body: file,
          cache: "no-store",
          signal: controller.signal,
        });
        const body = (await response.json().catch(() => null)) as
          | (BrowserUploadResult & { status?: number })
          | { status: number }
          | null;

        if (response.ok && body && "sha256" in body) {
          setPhase({ kind: "stored", result: body, name: file.name, mimeType: file.type || undefined });
          return;
        }
        const status = typeof body?.status === "number" ? body.status : response.status;
        const outcome = classifyFromStatus(status);
        setPhase({ kind: "failed", outcome });
      } catch (error) {
        // A caller-initiated cancel is a safe stop: nothing is committed
        // until the API answers 201.
        if ((error as Error)?.name === "AbortError") {
          setPhase({ kind: "ready", file });
          return;
        }
        setPhase({ kind: "failed", outcome: "network" });
      } finally {
        abort.current = null;
      }
    },
    [projectId],
  );

  const onFiles = useCallback(
    (files: FileList | null) => {
      const file = files?.[0];
      if (!file) return;
      const check = sizeGuidance(file.size);
      if (!check.ok) {
        setGuidance(check.detail ?? null);
        setPhase({ kind: "idle" });
        return;
      }
      setGuidance(null);
      setPhase({ kind: "ready", file });
    },
    [],
  );

  const onDrop = useCallback(
    (event: React.DragEvent) => {
      event.preventDefault();
      onFiles(event.dataTransfer?.files ?? null);
    },
    [onFiles],
  );

  return (
    <div className="upload" aria-live="polite">
      {phase.kind === "idle" || phase.kind === "ready" ? (
        <div
          className="upload__dropzone"
          onDragOver={(event) => event.preventDefault()}
          onDrop={onDrop}
        >
          <label className="upload__label" htmlFor="artifact-file">
            Choose a file to store in this project
          </label>
          <input
            ref={inputRef}
            id="artifact-file"
            className="upload__input"
            type="file"
            onChange={(event) => onFiles(event.target.files)}
            aria-describedby="artifact-file-hint"
          />
          <p id="artifact-file-hint" className="upload__hint">
            Any file type is accepted and stored as untrusted bytes. Maximum {formatBytes(MAX_UPLOAD_BYTES)}; the
            server enforces the limit. Or drag a file onto this area.
          </p>
          {guidance ? (
            <p className="upload__guidance" role="alert">
              {guidance}
            </p>
          ) : null}
          {phase.kind === "ready" ? (
            <div className="upload__ready">
              <p className="upload__file">
                {phase.file.name} — {formatBytes(phase.file.size)}
              </p>
              <button type="button" className="state__retry" onClick={() => void startUpload(phase.file)}>
                Store in project
              </button>
            </div>
          ) : null}
        </div>
      ) : null}

      {phase.kind === "streaming" ? (
        <div className="upload__streaming" role="status">
          <p className="upload__file">
            Streaming {phase.file.name} ({formatBytes(phase.file.size)}) to storage…
          </p>
          {/* The transport cannot report wire progress for a streamed body;
              an invented percentage would be a lie (issue #310 task 4). */}
          <p className="upload__hint">Large files take a while. You can cancel safely — nothing is stored until the server confirms.</p>
          <button
            type="button"
            className="state__retry"
            onClick={() => {
              abort.current?.abort();
            }}
          >
            Cancel
          </button>
        </div>
      ) : null}

      {phase.kind === "stored" ? (
        <div className="upload__result">
          <UploadReceipt
            result={phase.result}
            clientSupplied={{ filename: phase.name, mimeType: phase.mimeType }}
          />
          <button type="button" className="state__retry" onClick={() => setPhase({ kind: "idle" })}>
            Upload another artifact
          </button>
        </div>
      ) : null}

      {phase.kind === "failed" ? (
        <div className="upload__failure" role="alert">
          <p className="upload__failure-label">{uploadOutcomeView(phase.outcome).label}</p>
          <p className="upload__hint">{uploadOutcomeView(phase.outcome).detail}</p>
          <button type="button" className="state__retry" onClick={() => setPhase({ kind: "idle" })}>
            Start a new upload
          </button>
        </div>
      ) : null}
    </div>
  );
}

function classifyFromStatus(status: number): Exclude<UploadOutcome, "stored"> {
  // The relay returns the API's status verbatim; the shared classifier maps
  // it. "stored" cannot occur here (response.ok was false) but the type
  // requires the narrowing.
  const outcome = classifyUploadOutcome(status);
  return outcome === "stored" ? "unknown" : outcome;
}
