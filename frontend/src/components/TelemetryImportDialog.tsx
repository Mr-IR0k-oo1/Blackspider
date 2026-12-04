import { Database, FileText, FolderOpen, KeyRound, RefreshCw, RotateCcw, Upload, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { parseAnalystApiSnapshot, parseTelemetryBundle, type RawTelemetryBundle } from "../data/sampleTelemetry";
import type { TelemetryDataset } from "../types/telemetry";

interface TelemetryImportDialogProps {
  open: boolean;
  currentSourceLabel: string;
  onClose: () => void;
  onLoadDataset: (dataset: TelemetryDataset) => void;
  onResetSample: () => void;
}

export function TelemetryImportDialog({
  open,
  currentSourceLabel,
  onClose,
  onLoadDataset,
  onResetSample,
}: TelemetryImportDialogProps) {
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [analystUrl, setAnalystUrl] = useState("http://127.0.0.1:8787");
  const [bearerToken, setBearerToken] = useState("");
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setErrorMessage(null);
    setStatusMessage(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  async function loadFromLocalApi(mode: "agent_output" | "fixture") {
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const endpoint = mode === "fixture" ? "/api/telemetry?source=fixture" : "/api/telemetry";
      const res = await fetch(endpoint);
      const data = (await res.json()) as {
        available?: boolean;
        message?: string;
        files?: RawTelemetryBundle;
      };
      if (!res.ok || !data.available || !data.files) {
        setErrorMessage(
          data.message ||
            "No local telemetry files were found on disk. Start the BlackSpider agent, load the fixture, or drop JSONL files below."
        );
        return;
      }
      const dataset = parseTelemetryBundle({
        ...data.files,
        source: "local-api",
        sourceLabel: mode === "fixture" ? "Correlated fixture (fixtures/analyst_sample)" : "Local agent_output/ stream",
      });
      if (dataset.events.length === 0 && dataset.detections.length === 0 && dataset.authEvents.length === 0) {
        setErrorMessage("Telemetry directory exists, but contains 0 parsed commands, detections, or auth events.");
        return;
      }
      onLoadDataset(dataset);
      onClose();
    } catch {
      setErrorMessage("Could not reach /api/telemetry. If serving static dist/, drop your JSONL or export JSON files below.");
    } finally {
      setBusy(false);
    }
  }

  async function loadFromAnalystApi() {
    const token = bearerToken.trim();
    if (!token) {
      setErrorMessage("Enter the Bearer token printed by `blackspider analyst`.");
      return;
    }
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const params = new URLSearchParams({ baseUrl: analystUrl.trim() || "http://127.0.0.1:8787" });
      const res = await fetch(`/api/analyst-snapshot?${params.toString()}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = (await res.json()) as {
        error?: string;
        snapshot?: unknown;
        tracesByCommandId?: Record<string, Array<{ line_number?: number; text?: string }>>;
      };
      if (!res.ok || !data.snapshot) {
        setErrorMessage(data.error || `Analyst API returned HTTP ${res.status}.`);
        return;
      }
      const dataset = parseAnalystApiSnapshot(data.snapshot, {
        source: "analyst-api",
        sourceLabel: `blackspider analyst (${analystUrl.trim()})`,
        tracesByCommandId: data.tracesByCommandId,
      });
      onLoadDataset(dataset);
      onClose();
    } catch {
      setErrorMessage("Could not reach `blackspider analyst` via /api/analyst-snapshot.");
    } finally {
      setBusy(false);
    }
  }

  async function handleFiles(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    setBusy(true);
    setErrorMessage(null);
    setStatusMessage(null);
    try {
      const bundle: RawTelemetryBundle = {
        source: "uploaded",
        sourceLabel: `Loaded ${fileList.length} file${fileList.length === 1 ? "" : "s"}`,
      };
      const loadedNames: string[] = [];

      for (const file of Array.from(fileList)) {
        const text = await file.text();
        const name = file.name.toLowerCase();

        // Support exported JSON snapshots from `blackspider analyst` (`GET /api/v1/export.json` or `/api/v1/snapshot`).
        if (name.endsWith(".json") && !name.includes("storage_status")) {
          try {
            const parsed = JSON.parse(text) as Record<string, unknown>;
            if (parsed && typeof parsed === "object" && ("snapshot" in parsed || ("commands" in parsed && "detections" in parsed))) {
              const dataset = parseAnalystApiSnapshot(parsed, {
                source: "uploaded",
                sourceLabel: `Imported ${file.name}`,
              });
              onLoadDataset(dataset);
              onClose();
              return;
            }
          } catch {
            // Fall through to line-by-line auto-detection.
          }
        }

        if (name.includes("intent_full")) {
          bundle.intentFullText = text;
          loadedNames.push(file.name);
        } else if (name.includes("intent_output") || name.includes("intent")) {
          bundle.intentSummaryText = text;
          loadedNames.push(file.name);
        } else if (name.includes("command_telemetry")) {
          bundle.commandTelemetryText = text;
          loadedNames.push(file.name);
        } else if (name.includes("clean_syscalls") && name.endsWith(".jsonl")) {
          bundle.cleanSyscallsJsonlText = text;
          loadedNames.push(file.name);
        } else if (name.includes("auth_events")) {
          bundle.authEventsText = text;
          loadedNames.push(file.name);
        } else if (name.includes("network_attempts")) {
          bundle.networkAttemptsText = text;
          loadedNames.push(file.name);
        } else if (name.includes("detections")) {
          bundle.detectionsText = text;
          loadedNames.push(file.name);
        } else if (name.includes("storage_status")) {
          bundle.storageStatusText = text;
          loadedNames.push(file.name);
        } else if (name.includes("clean_events")) {
          bundle.cleanEventsText = text;
          loadedNames.push(file.name);
        } else if (name.includes("events")) {
          bundle.eventsText = text;
          loadedNames.push(file.name);
        } else if (name.includes("syscall")) {
          if (text.trim().startsWith("{")) bundle.cleanSyscallsJsonlText = text;
          else bundle.syscallsText = text;
          loadedNames.push(file.name);
        } else if (text.trim().startsWith("{")) {
          const firstLine = text.split(/\r?\n/).find(l => l.trim().startsWith("{"));
          if (firstLine) {
            const obj = JSON.parse(firstLine) as Record<string, unknown>;
            if ("all_tactic_probabilities" in obj) bundle.intentFullText = text;
            else if ("predicted_tactic_id" in obj) bundle.intentSummaryText = text;
            else if ("rule_id" in obj && "detection_id" in obj) bundle.detectionsText = text;
            else if ("auth_result" in obj) bundle.authEventsText = text;
            else if ("outcome" in obj && "dst_ip" in obj) bundle.networkAttemptsText = text;
            else if ("trace_status" in obj && "duration_ms" in obj) bundle.commandTelemetryText = text;
            else if ("chunk_index" in obj && "lines" in obj) bundle.cleanSyscallsJsonlText = text;
            else if ("event" in obj) bundle.eventsText = text;
            else if ("cmd" in obj) bundle.cleanEventsText = text;
            loadedNames.push(file.name);
          }
        }
      }

      const dataset = parseTelemetryBundle(bundle);
      if (dataset.events.length === 0 && dataset.detections.length === 0 && dataset.authEvents.length === 0) {
        setErrorMessage(
          "No BlackSpider telemetry records found. Select output JSONL files or an exported blackspider-investigation-v1.json."
        );
        return;
      }

      setStatusMessage(`Parsed ${dataset.events.length} commands and ${dataset.detections.length} detections from ${loadedNames.join(", ")}.`);
      onLoadDataset(dataset);
      onClose();
    } catch (err) {
      setErrorMessage(
        err instanceof Error
          ? `Failed to read telemetry files: ${err.message}. Check that the selected files are UTF-8 JSONL or JSON.`
          : "Failed to read selected files."
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="cmdk-backdrop" role="presentation" onClick={onClose}>
      <div
        className="import-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Load BlackSpider telemetry files"
        onClick={e => e.stopPropagation()}
      >
        <header className="import-dialog__head">
          <div>
            <h2>Load telemetry dataset</h2>
            <p>Active source: <strong>{currentSourceLabel}</strong></p>
          </div>
          <button type="button" className="icon-button" aria-label="Close telemetry loader" onClick={onClose}>
            <X size={17} />
          </button>
        </header>

        <div className="import-dialog__body">
          <div
            className={`drop-zone ${dragging ? "drop-zone--active" : ""}`}
            onDragOver={e => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={e => {
              e.preventDefault();
              setDragging(false);
              void handleFiles(e.dataTransfer.files);
            }}
          >
            <Upload size={22} aria-hidden="true" />
            <strong>Drop BlackSpider output files here</strong>
            <p>
              Accepts <code>command_telemetry.jsonl</code>, <code>clean_syscalls.jsonl</code>,{" "}
              <code>auth_events.jsonl</code>, <code>network_attempts.jsonl</code>, <code>detections.jsonl</code>,{" "}
              <code>intent_output_log.jsonl</code>, <code>clean_events.jsonl</code>, and{" "}
              <code>blackspider-investigation-v1.json</code>. Parsed locally in your browser.
            </p>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              accept=".jsonl,.log,.json,.txt"
              className="sr-only"
              onChange={e => void handleFiles(e.target.files)}
            />
            <button
              type="button"
              className="quiet-button"
              disabled={busy}
              onClick={() => fileInputRef.current?.click()}
            >
              <FolderOpen size={15} /> Choose files
            </button>
          </div>

          <form
            className="analyst-connect-box"
            onSubmit={e => {
              e.preventDefault();
              void loadFromAnalystApi();
            }}
          >
            <div className="analyst-connect-box__head">
              <KeyRound size={14} aria-hidden="true" />
              <strong>Connect to <code>blackspider analyst</code> API</strong>
            </div>
            <div className="analyst-connect-box__fields">
              <input
                type="url"
                value={analystUrl}
                onChange={e => setAnalystUrl(e.target.value)}
                placeholder="http://127.0.0.1:8787"
                aria-label="BlackSpider analyst URL"
              />
              <input
                type="password"
                value={bearerToken}
                onChange={e => setBearerToken(e.target.value)}
                placeholder="Bearer token"
                aria-label="BlackSpider analyst Bearer token"
                autoComplete="off"
              />
              <button type="submit" className="quiet-button" disabled={busy}>
                Connect
              </button>
            </div>
          </form>

          {errorMessage && (
            <div className="inline-alert inline-alert--error" role="alert">
              <FileText size={16} aria-hidden="true" />
              <span>{errorMessage}</span>
            </div>
          )}

          {statusMessage && (
            <div className="inline-alert inline-alert--ok" role="status">
              <span>{statusMessage}</span>
            </div>
          )}

          <div className="import-actions">
            <button type="button" className="primary-button" disabled={busy} onClick={() => void loadFromLocalApi("agent_output")}>
              <RefreshCw size={15} />
              <span>{busy ? "Reading…" : "Read agent_output/"}</span>
            </button>
            <button type="button" className="quiet-button" disabled={busy} onClick={() => void loadFromLocalApi("fixture")}>
              <Database size={15} />
              <span>Load analyst fixture</span>
            </button>
            <button
              type="button"
              className="quiet-button"
              disabled={busy}
              onClick={() => {
                onResetSample();
                onClose();
              }}
            >
              <RotateCcw size={15} />
              <span>Watch live agent_output/</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
