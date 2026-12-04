import { ArrowRight, Binary, ChevronRight, Terminal } from "lucide-react";
import { formatUtcStamp, formatUtcTime, tacticName, tacticTone } from "../data/sampleTelemetry";
import type { CommandTelemetry, SessionRecord } from "../types/telemetry";

interface SessionsViewProps {
  sessions: SessionRecord[];
  selectedSessionId: string | null;
  onSelectSession: (sessionId: string) => void;
  onInspectEvent: (event: CommandTelemetry) => void;
}

export function SessionsView({
  sessions,
  selectedSessionId,
  onSelectSession,
  onInspectEvent,
}: SessionsViewProps) {
  const activeSession = sessions.find(s => s.session_id === selectedSessionId) ?? sessions[0] ?? null;

  return (
    <section className="sessions-layout" aria-label="SSH session explorer">
      <div className="view-header">
        <div>
          <h1>SSH session progression</h1>
          <p className="masthead__lede">
            Each SSH login receives a unique session id so the intent classifier tracks tactic escalation per
            attacker independently.
          </p>
        </div>
        <span className="mono-badge">{sessions.length} tracked sessions</span>
      </div>

      <div className="sessions-split">
        <aside className="panel session-list-panel" aria-label="Session list">
          <div className="panel__head">
            <h2>Sessions</h2>
            <span className="muted-caption">Ordered by start time</span>
          </div>
          <div className="session-cards">
            {sessions.map(session => {
              const selected = activeSession?.session_id === session.session_id;
              return (
                <button
                  key={session.session_id}
                  type="button"
                  className={`session-card ${selected ? "session-card--active" : ""}`}
                  onClick={() => onSelectSession(session.session_id)}
                >
                  <div className="session-card__top">
                    <span className="session-card__ip">{session.src_ip}</span>
                    <span className={`severity severity--${session.peak_severity}`}>{session.peak_severity}</span>
                  </div>
                  <div className="session-card__meta">
                    <code>{session.session_id}</code>
                    <span>·</span>
                    <span>{session.mode}</span>
                    <span>·</span>
                    <span>{session.commands.length} cmds</span>
                    {session.detection_count > 0 && (
                      <>
                        <span>·</span>
                        <span>{session.detection_count} dets</span>
                      </>
                    )}
                  </div>
                  <div className="session-card__chain">
                    {session.progression.map((tid, idx) => (
                      <span key={`${tid}-${idx}`} className="mini-tactic">
                        {tid}
                      </span>
                    ))}
                  </div>
                </button>
              );
            })}
          </div>
        </aside>

        <article className="panel session-detail-panel">
          {!activeSession ? (
            <div className="empty-state">
              <Terminal size={20} aria-hidden="true" />
              <p>No sessions recorded in the active dataset.</p>
            </div>
          ) : (
            <>
              <div className="panel__head">
                <div>
                  <h2>
                    Session <code>{activeSession.session_id}</code>
                  </h2>
                  <p className="panel-explainer">
                    {activeSession.user}@web-prod-01 from {activeSession.src_ip}
                    {activeSession.src_port ? `:${activeSession.src_port}` : ""} · started{" "}
                    {formatUtcStamp(activeSession.started_at)}
                  </p>
                </div>
                <div className="session-badges">
                  <span className="mono-badge">{activeSession.mode}</span>
                  <span className={`status-pill ${activeSession.active ? "status-pill--live" : ""}`}>
                    {activeSession.active ? "Active window" : "Closed"}
                  </span>
                </div>
              </div>

              <div className="session-kpis" aria-label="Session summary metrics">
                <div className="session-kpi">
                  <span>Commands</span>
                  <strong>{activeSession.commands.length}</strong>
                </div>
                <div className="session-kpi">
                  <span>Decoded payloads</span>
                  <strong>{activeSession.decoded_count}</strong>
                </div>
                <div className="session-kpi">
                  <span>Rule detections</span>
                  <strong>{activeSession.detection_count}</strong>
                </div>
                <div className="session-kpi">
                  <span>Blocked egress</span>
                  <strong>{activeSession.network_attempt_count}</strong>
                </div>
              </div>

              <div className="session-chain-banner">
                <span className="session-chain-banner__label">Observed progression:</span>
                <div className="progression-strip">
                  {activeSession.progression.map((tid, idx) => (
                    <span key={`${tid}-${idx}`} className="progression-node">
                      <span className={`tactic-swatch tactic-${tacticTone(tid)}`} />
                      <code>{tid}</code>
                      <span>{tacticName(tid)}</span>
                      {idx < activeSession.progression.length - 1 && <ArrowRight size={13} aria-hidden="true" />}
                    </span>
                  ))}
                </div>
              </div>

              <div className="replay-list">
                {activeSession.commands.map((cmd, idx) => (
                  <button
                    key={cmd.id}
                    type="button"
                    className="replay-step"
                    onClick={() => onInspectEvent(cmd)}
                  >
                    <div className="replay-step__index">#{idx + 1}</div>
                    <div className="replay-step__main">
                      <div className="replay-step__top">
                        <time>{formatUtcTime(cmd.command_ts)}</time>
                        <code className="replay-step__cwd">{cmd.cwd}</code>
                        {cmd.trace_status && <span className="mono-badge">{cmd.trace_status}</span>}
                        {cmd.exit_code !== undefined && cmd.exit_code !== null && (
                          <span className="mono-badge">exit {cmd.exit_code}</span>
                        )}
                        {cmd.raw && (
                          <span className="decoded-badge">
                            <Binary size={11} aria-hidden="true" /> {cmd.encoding ?? "decoded"}
                          </span>
                        )}
                      </div>
                      <pre className="replay-step__cmd">
                        <code>$ {cmd.cmd}</code>
                      </pre>
                      {cmd.raw && (
                        <p className="replay-step__raw">
                          Raw payload: <code>{cmd.raw}</code>
                        </p>
                      )}
                      <div className="replay-step__foot">
                        <span className="tactic-inline">
                          <span className={`tactic-swatch tactic-${tacticTone(cmd.predicted_tactic_id)}`} />
                          {cmd.predicted_tactic_id} · {cmd.predicted_tactic_name} ({Math.round(cmd.confidence * 100)}%)
                        </span>
                        {cmd.likely_next_tactics[0] && (
                          <span className="muted-caption">
                            Next likely: {cmd.likely_next_tactics[0].tactic_id}{" "}
                            {tacticName(cmd.likely_next_tactics[0].tactic_id)} (
                            {Math.round(cmd.likely_next_tactics[0].probability * 100)}%)
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="replay-step__right">
                      <span className={`severity severity--${cmd.severity}`}>{cmd.severity}</span>
                      <ChevronRight size={16} aria-hidden="true" />
                    </div>
                  </button>
                ))}
              </div>
            </>
          )}
        </article>
      </div>
    </section>
  );
}
