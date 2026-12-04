import { ArrowRight, Check, Copy, ExternalLink, ShieldAlert, Terminal, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { cleanMitreDescription, formatUtcStamp, tacticName, tacticTone } from "../data/sampleTelemetry";
import type { CommandTelemetry } from "../types/telemetry";

interface EventInspectorProps {
  event: CommandTelemetry | null;
  onClose: () => void;
  onOpenSession: (sessionId: string) => void;
}

export function EventInspector({ event, onClose, onOpenSession }: EventInspectorProps) {
  const [copied, setCopied] = useState(false);
  const [syscallFilter, setSyscallFilter] = useState<"all" | "process" | "file" | "network">("all");
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    setCopied(false);
    setSyscallFilter("all");
  }, [event?.id]);

  useEffect(() => {
    if (!event) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [event, onClose]);

  if (!event) return null;

  const probabilities = Object.entries(event.all_tactic_probabilities).sort((a, b) => b[1] - a[1]);
  const visibleSyscalls =
    syscallFilter === "all" ? event.syscalls : event.syscalls.filter(s => s.category === syscallFilter);

  async function copyCommand() {
    if (!event) return;
    try {
      await navigator.clipboard.writeText(event.cmd);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2400);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="drawer-backdrop" role="presentation" onClick={onClose}>
      <aside
        className="inspector-drawer"
        role="dialog"
        aria-modal="true"
        aria-label={`Inspect command ${event.cmd}`}
        onClick={e => e.stopPropagation()}
      >
        <header className="inspector-drawer__head">
          <div className="inspector-drawer__title">
            <div className="inspector-drawer__badges">
              <span className={`severity severity--${event.severity}`}>{event.severity}</span>
              <span className="mono-badge">{event.predicted_tactic_id}</span>
              <span className="mono-badge">{(event.confidence * 100).toFixed(1)}% conf</span>
              {event.raw && <span className="decoded-badge">Decoded {event.encoding ?? "payload"}</span>}
            </div>
            <h2>Command forensic record</h2>
            <p className="inspector-drawer__sub">
              Session <code>{event.session_id}</code> · {event.src_ip}
              {event.src_port ? `:${event.src_port}` : ""} · {formatUtcStamp(event.command_ts)}
            </p>
          </div>
          <button
            ref={closeRef}
            type="button"
            className="icon-button"
            aria-label="Close forensic inspector"
            onClick={onClose}
          >
            <X size={17} />
          </button>
        </header>

        <div className="inspector-drawer__body">
          <section className="inspector-block">
            <div className="inspector-block__head">
              <h3>Executed command</h3>
              <button
                type="button"
                className={`quiet-button quiet-button--compact ${copied ? "is-copied" : ""}`}
                onClick={copyCommand}
              >
                {copied ? <Check size={14} /> : <Copy size={14} />}
                <span>{copied ? "Copied" : "Copy"}</span>
              </button>
            </div>
            <pre className="code-frame">
              <code>{`$ ${event.cmd}`}</code>
            </pre>
            {event.raw && (
              <div className="decoded-diff">
                <span>Typed in shell ({event.encoding ?? "encoded"}):</span>
                <code>{event.raw}</code>
              </div>
            )}
            <dl className="meta-kv">
              <div>
                <dt>Working dir</dt>
                <dd><code>{event.cwd}</code></dd>
              </div>
              <div>
                <dt>Decoy user</dt>
                <dd><code>{event.user}</code></dd>
              </div>
              <div>
                <dt>SSH mode</dt>
                <dd><code>{event.mode}</code></dd>
              </div>
              <div>
                <dt>Previous tactic</dt>
                <dd><code>{event.previous_tactic ? `${event.previous_tactic} · ${tacticName(event.previous_tactic)}` : "Session start"}</code></dd>
              </div>
              {event.command_id && (
                <div>
                  <dt>Command ID</dt>
                  <dd><code>{event.command_id}</code></dd>
                </div>
              )}
              {(event.exit_code !== undefined || event.duration_ms !== undefined || event.trace_status) && (
                <div>
                  <dt>Lifecycle &amp; trace</dt>
                  <dd>
                    <code>
                      exit={event.exit_code ?? "?"} · {event.duration_ms ?? 0}ms · {event.trace_status ?? "captured"}
                      {event.trace_truncated ? " (truncated)" : ""}
                    </code>
                  </dd>
                </div>
              )}
            </dl>
          </section>

          <section className="inspector-block">
            <div className="inspector-block__head">
              <h3>Intent classification distribution</h3>
              <span className="muted-caption">{event.predicted_tactic_name}</span>
            </div>
            <div className="prob-list">
              {probabilities.map(([tid, prob]) => (
                <div key={tid} className="prob-row">
                  <div className="prob-row__label">
                    <span className={`tactic-swatch tactic-${tacticTone(tid)}`} />
                    <span>{tid} · {tacticName(tid)}</span>
                    <strong>{(prob * 100).toFixed(1)}%</strong>
                  </div>
                  <div className="meter">
                    <span
                      className={`tactic-${tacticTone(tid)}`}
                      style={{ width: `${Math.max(2, Math.min(100, prob * 100))}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </section>

          {event.likely_next_tactics.length > 0 && (
            <section className="inspector-block">
              <div className="inspector-block__head">
                <h3>Markov next-tactic forecast</h3>
                <span className="muted-caption">transition_matrix.json</span>
              </div>
              <div className="forecast-grid">
                {event.likely_next_tactics.map(next => (
                  <div key={next.tactic_id} className="forecast-chip">
                    <span className="forecast-chip__id">{next.tactic_id}</span>
                    <span className="forecast-chip__name">{tacticName(next.tactic_id)}</span>
                    <strong>{Math.round(next.probability * 100)}%</strong>
                  </div>
                ))}
              </div>
            </section>
          )}

          {event.possible_techniques.length > 0 && (
            <section className="inspector-block">
              <div className="inspector-block__head">
                <h3>Mapped MITRE ATT&amp;CK techniques</h3>
                <span className="muted-caption">Linux platform</span>
              </div>
              <div className="technique-list">
                {event.possible_techniques.map(tech => (
                  <article key={tech.technique_id} className="technique-card">
                    <div className="technique-card__top">
                      <code>{tech.technique_id}</code>
                      <strong>{tech.name}</strong>
                    </div>
                    {tech.description && <p>{cleanMitreDescription(tech.description, 320)}</p>}
                  </article>
                ))}
              </div>
            </section>
          )}

          <section className="inspector-block">
            <div className="inspector-block__head">
              <h3>
                <Terminal size={15} aria-hidden="true" /> Syscall trace (<code>strace -f</code>)
              </h3>
              <div className="segmented-tabs" role="tablist" aria-label="Filter syscalls">
                {(["all", "process", "file", "network"] as const).map(tab => (
                  <button
                    key={tab}
                    type="button"
                    role="tab"
                    aria-selected={syscallFilter === tab}
                    className={`seg-tab ${syscallFilter === tab ? "seg-tab--active" : ""}`}
                    onClick={() => setSyscallFilter(tab)}
                  >
                    {tab}
                  </button>
                ))}
              </div>
            </div>
            {visibleSyscalls.length === 0 ? (
              <p className="empty-inline">
                No {syscallFilter === "all" ? "" : `${syscallFilter} `}syscalls attached to this command.
              </p>
            ) : (
              <div className="syscall-list">
                {visibleSyscalls.map((line, i) => (
                  <div key={`${line.pid}-${line.syscall}-${i}`} className={`syscall-row syscall-row--${line.category}`}>
                    <span className="syscall-pid">{line.pid || "—"}</span>
                    <code className="syscall-call">
                      <strong>{line.syscall}</strong>({line.args})
                    </code>
                    <span className={`syscall-res ${line.result.startsWith("-1") ? "syscall-res--err" : ""}`}>
                      = {line.result}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="inspector-block">
            <div className="inspector-block__head">
              <h3>Session progression chain</h3>
            </div>
            <div className="progression-strip">
              {event.session_progression.map((tid, idx) => (
                <span key={`${tid}-${idx}`} className="progression-node">
                  <code>{tid}</code>
                  <span>{tacticName(tid)}</span>
                  {idx < event.session_progression.length - 1 && <ArrowRight size={13} aria-hidden="true" />}
                </span>
              ))}
            </div>
          </section>
        </div>

        <footer className="inspector-drawer__foot">
          <span className="inspector-drawer__foot-note">
            <ShieldAlert size={14} aria-hidden="true" /> Untrusted input rendered escaped; read-only view
          </span>
          <button
            type="button"
            className="primary-button"
            onClick={() => {
              onOpenSession(event.session_id);
              onClose();
            }}
          >
            <span>Open session replay</span>
            <ExternalLink size={15} />
          </button>
        </footer>
      </aside>
    </div>
  );
}
