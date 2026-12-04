import { ArrowUpRight, Binary, ChevronRight, Clock3, Search, ShieldCheck, SlidersHorizontal, Terminal } from "lucide-react";
import { useMemo, useState } from "react";
import { compareSeverity, formatUtcTime, tacticTone } from "../data/sampleTelemetry";
import type { CommandTelemetry, NavSection, SessionRecord, TelemetryDataset } from "../types/telemetry";

interface OverviewViewProps {
  dataset: TelemetryDataset;
  onInspectEvent: (event: CommandTelemetry) => void;
  onOpenSession: (sessionId: string) => void;
  onNavigate: (section: NavSection) => void;
}

export function OverviewView({
  dataset,
  onInspectEvent,
  onOpenSession,
  onNavigate,
}: OverviewViewProps) {
  const [riskFilter, setRiskFilter] = useState<"all" | "elevated" | "decoded">("all");
  const [tacticFilter, setTacticFilter] = useState<string | null>(null);
  const [inlineQuery, setInlineQuery] = useState("");

  const metrics = useMemo(() => {
    const totalCommands = dataset.events.length;
    const activeSessions = dataset.sessions.filter(s => s.active).length;
    const interactiveSessions = dataset.sessions.filter(s => s.mode === "interactive").length;
    const execSessions = dataset.sessions.filter(s => s.mode === "exec").length;
    const elevatedEvents = dataset.events.filter(e => e.severity === "critical" || e.severity === "high").length;
    const decodedPayloads = dataset.events.filter(e => Boolean(e.raw)).length;
    const uniqueIps = new Set(dataset.events.map(e => e.src_ip)).size;

    return {
      totalCommands,
      totalSessions: dataset.sessions.length,
      activeSessions,
      interactiveSessions,
      execSessions,
      elevatedEvents,
      decodedPayloads,
      uniqueIps,
    };
  }, [dataset]);

  const tacticDistribution = useMemo(() => {
    const counts = new Map<string, { id: string; name: string; count: number; totalConf: number }>();
    for (const ev of dataset.events) {
      const existing = counts.get(ev.predicted_tactic_id) ?? {
        id: ev.predicted_tactic_id,
        name: ev.predicted_tactic_name,
        count: 0,
        totalConf: 0,
      };
      existing.count += 1;
      existing.totalConf += ev.confidence;
      counts.set(ev.predicted_tactic_id, existing);
    }
    const list = [...counts.values()].sort((a, b) => b.count - a.count);
    const maxCount = list[0]?.count ?? 1;
    return list.map(item => ({
      ...item,
      avgConf: item.count > 0 ? item.totalConf / item.count : 0,
      pct: (item.count / maxCount) * 100,
      tone: tacticTone(item.id),
    }));
  }, [dataset.events]);

  const prioritySession = useMemo<SessionRecord | null>(() => {
    if (dataset.sessions.length === 0) return null;
    return [...dataset.sessions].sort((a, b) => {
      const sevDiff = compareSeverity(a.peak_severity, b.peak_severity);
      if (sevDiff !== 0) return sevDiff;
      return b.commands.length - a.commands.length;
    })[0]!;
  }, [dataset.sessions]);

  const filteredEvents = useMemo(() => {
    const q = inlineQuery.trim().toLowerCase();
    return dataset.events.filter(ev => {
      if (riskFilter === "elevated" && ev.severity !== "critical" && ev.severity !== "high") return false;
      if (riskFilter === "decoded" && !ev.raw) return false;
      if (tacticFilter && ev.predicted_tactic_id !== tacticFilter) return false;
      if (!q) return true;
      return (
        ev.cmd.toLowerCase().includes(q) ||
        ev.src_ip.toLowerCase().includes(q) ||
        ev.session_id.toLowerCase().includes(q) ||
        ev.predicted_tactic_name.toLowerCase().includes(q) ||
        ev.predicted_tactic_id.toLowerCase().includes(q)
      );
    });
  }, [dataset.events, inlineQuery, riskFilter, tacticFilter]);

  return (
    <>
      <section className="masthead">
        <div>
          <h1>
            Trace every SSH session. <span className="masthead__accent">Verify</span> every tactic.
          </h1>
          <p className="masthead__lede">
            BlackSpider turns fake-shell commands, Base64/Hex payload decoding, and <code>strace -f</code> traces into a
            per-session MITRE ATT&amp;CK timeline with next-tactic forecasts.
          </p>
        </div>

        <button type="button" className="containment-card" onClick={() => onNavigate("containment")}>
          <ShieldCheck size={20} aria-hidden="true" />
          <div>
            <strong>
              {dataset.storageStatus?.any_writes_halted
                ? "Storage writes halted"
                : "Sensor isolation active"}
            </strong>
            <span>
              Loopback bind · forwarding off ·{" "}
              {dataset.source === "live-idle"
                ? "awaiting agent_output/"
                : dataset.source === "analyst-api"
                  ? "analyst API live"
                  : dataset.source === "local-api"
                    ? "local stream"
                    : "imported bundle"}
            </span>
          </div>
          <ArrowUpRight size={16} aria-hidden="true" />
        </button>
      </section>

      <section className="pipeline-steps" aria-label="How BlackSpider works">
        <div className="pipeline-step">
          <span className="pipeline-step__num">01 · Capture</span>
          <strong>Fake-shell &amp; strace -f</strong>
          <span>Logs SSH logins, shell commands, and child syscalls inside an isolated container.</span>
        </div>
        <div className="pipeline-step">
          <span className="pipeline-step__num">02 · Clean &amp; Correlate</span>
          <strong>Payload decode &amp; rule engine</strong>
          <span>Unwraps Base64/Hex commands and corroborates auth, process, and blocked egress.</span>
        </div>
        <div className="pipeline-step">
          <span className="pipeline-step__num">03 · Classify &amp; Forecast</span>
          <strong>MiniLM &amp; Markov transitions</strong>
          <span>Maps each command to 12 ATT&amp;CK tactics and predicts the attacker&apos;s next move.</span>
        </div>
      </section>

      <section className="signal-strip" aria-label="Telemetry summary">
        <button
          type="button"
          className={`signal-stat ${riskFilter === "all" && !tacticFilter ? "signal-stat--selected" : ""}`}
          onClick={() => {
            setRiskFilter("all");
            setTacticFilter(null);
          }}
        >
          <span>CAPTURED COMMANDS</span>
          <strong>{metrics.totalCommands}</strong>
          <small>
            {metrics.uniqueIps} source {metrics.uniqueIps === 1 ? "IP" : "IPs"}
          </small>
        </button>

        <button
          type="button"
          className="signal-stat"
          onClick={() => onNavigate("sessions")}
        >
          <span>SSH SESSIONS</span>
          <strong>{metrics.totalSessions}</strong>
          <small>
            {metrics.interactiveSessions} interactive · {metrics.execSessions} exec
          </small>
        </button>

        <button
          type="button"
          className={`signal-stat signal-stat--elevated ${riskFilter === "elevated" ? "signal-stat--selected" : ""}`}
          onClick={() => setRiskFilter(prev => (prev === "elevated" ? "all" : "elevated"))}
        >
          <span>ELEVATED RISK</span>
          <strong>{metrics.elevatedEvents}</strong>
          <small>Critical &amp; high intent events</small>
        </button>

        <button
          type="button"
          className={`signal-stat ${riskFilter === "decoded" ? "signal-stat--selected" : ""}`}
          onClick={() => setRiskFilter(prev => (prev === "decoded" ? "all" : "decoded"))}
        >
          <span>DECODED PAYLOADS</span>
          <strong>{metrics.decodedPayloads}</strong>
          <small>
            <Binary size={13} aria-hidden="true" /> Base64 &amp; hex unwrapped
          </small>
        </button>
      </section>

      <section className="dashboard-grid">
        <article className="panel event-panel">
          <div className="panel__head">
            <div>
              <h2>Session command timeline</h2>
              <p className="panel-explainer">
                Select any row to inspect raw-vs-decoded payloads, classifier probabilities, ATT&amp;CK techniques, and
                syscall traces.
              </p>
            </div>
            <div className="panel__controls">
              <div className="segmented-tabs" role="tablist" aria-label="Filter timeline">
                <button
                  type="button"
                  role="tab"
                  aria-selected={riskFilter === "all"}
                  className={`seg-tab ${riskFilter === "all" ? "seg-tab--active" : ""}`}
                  onClick={() => setRiskFilter("all")}
                >
                  All
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={riskFilter === "elevated"}
                  className={`seg-tab ${riskFilter === "elevated" ? "seg-tab--active" : ""}`}
                  onClick={() => setRiskFilter("elevated")}
                >
                  Elevated
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={riskFilter === "decoded"}
                  className={`seg-tab ${riskFilter === "decoded" ? "seg-tab--active" : ""}`}
                  onClick={() => setRiskFilter("decoded")}
                >
                  Decoded
                </button>
              </div>
            </div>
          </div>

          <div className="filter-bar">
            <label className="inline-search">
              <Search size={14} aria-hidden="true" />
              <span className="sr-only">Filter commands</span>
              <input
                type="search"
                value={inlineQuery}
                onChange={e => setInlineQuery(e.target.value)}
                placeholder="Filter by command, IP, session, or tactic…"
              />
            </label>
            {tacticFilter && (
              <button
                type="button"
                className="active-filter-chip"
                onClick={() => setTacticFilter(null)}
              >
                <SlidersHorizontal size={12} aria-hidden="true" />
                <span>Tactic: {tacticFilter}</span>
                <span aria-hidden="true">×</span>
              </button>
            )}
          </div>

          <div className="event-columns" aria-hidden="true">
            <span>UTC</span>
            <span>Source</span>
            <span>Command</span>
            <span>Tactic</span>
            <span>Conf</span>
            <span>Risk</span>
          </div>

          {filteredEvents.length === 0 ? (
            <div className="empty-state">
              <Terminal size={20} aria-hidden="true" />
              <p>
                {dataset.events.length === 0
                  ? "Waiting for live SSH telemetry in agent_output/ (or connect to blackspider analyst via Source)."
                  : "No commands match the current filter."}
              </p>
              {dataset.events.length > 0 && (
                <button
                  type="button"
                  className="quiet-button"
                  onClick={() => {
                    setRiskFilter("all");
                    setTacticFilter(null);
                    setInlineQuery("");
                  }}
                >
                  Clear filters
                </button>
              )}
            </div>
          ) : (
            <div className="event-list">
              {filteredEvents.map(event => (
                <button
                  key={event.id}
                  type="button"
                  className="event-row"
                  onClick={() => onInspectEvent(event)}
                >
                  <time>{formatUtcTime(event.command_ts)}</time>
                  <span className="event-source">{event.src_ip}</span>
                  <span className="event-cmd-cell">
                    <code>{event.cmd}</code>
                    {event.raw && (
                      <span className="encoding-tag">{event.encoding === "hex" ? "HEX" : "B64"}</span>
                    )}
                  </span>
                  <span className="event-tactic">
                    <code>{event.predicted_tactic_id}</code> · {event.predicted_tactic_name}
                  </span>
                  <span className="event-conf">{Math.round(event.confidence * 100)}%</span>
                  <span className={`severity severity--${event.severity}`}>{event.severity}</span>
                  <ChevronRight size={15} className="event-chevron" aria-hidden="true" />
                </button>
              ))}
            </div>
          )}

          <div className="panel__foot">
            <span className="muted-caption">
              Showing {filteredEvents.length} of {dataset.events.length} events
            </span>
            <button type="button" className="text-link" onClick={() => onNavigate("evidence")}>
              <span>Open full evidence log</span>
              <ArrowUpRight size={15} aria-hidden="true" />
            </button>
          </div>
        </article>

        <aside className="right-stack">
          <article className="panel pressure-panel">
            <div className="panel__head">
              <div>
                <h2>Tactic distribution</h2>
                <p className="panel-explainer">Click a tactic to filter the timeline.</p>
              </div>
              <Clock3 size={18} aria-hidden="true" />
            </div>

            <div className="tactic-list">
              {tacticDistribution.map(item => {
                const isSelected = tacticFilter === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`tactic-row ${isSelected ? "tactic-row--active" : ""}`}
                    onClick={() => setTacticFilter(prev => (prev === item.id ? null : item.id))}
                  >
                    <div>
                      <span className={`tactic-swatch tactic-${item.tone}`} />
                      <span className="tactic-row__name">{item.name}</span>
                      <span className="tactic-row__id">{item.id}</span>
                      <strong>{item.count}</strong>
                    </div>
                    <div className="meter">
                      <span className={`tactic-${item.tone}`} style={{ width: `${item.pct}%` }} />
                    </div>
                  </button>
                );
              })}
            </div>

            <p className="panel-note">
              Classifications come from local MiniLM embeddings paired with the trained linear model in{" "}
              <code>classifier.json</code>.
            </p>
          </article>

          {prioritySession && (
            <article className="panel hunt-panel">
              <div className="hunt-panel__head">
                <h2>Priority session review</h2>
                <span className={`severity severity--${prioritySession.peak_severity}`}>
                  {prioritySession.peak_severity}
                </span>
              </div>

              <div className="hunt-panel__body">
                <div className="session-sigil">{prioritySession.session_id.slice(-4).toUpperCase()}</div>
                <div>
                  <strong>{prioritySession.src_ip}</strong>
                  <span>
                    {prioritySession.commands.length} commands · {prioritySession.mode} ·{" "}
                    {prioritySession.decoded_count} decoded
                  </span>
                </div>
              </div>

              <div className="hunt-progression">
                {prioritySession.progression.slice(-4).map((tid, idx) => (
                  <span key={`${tid}-${idx}`} className="progression-pill">
                    {tid}
                  </span>
                ))}
              </div>

              <button
                type="button"
                className="primary-button"
                onClick={() => onOpenSession(prioritySession.session_id)}
              >
                <Search size={15} aria-hidden="true" />
                <span>Review session</span>
              </button>
            </article>
          )}
        </aside>
      </section>

      <footer className="evidence-bar">
        <div>
          <Terminal size={16} aria-hidden="true" />
          <span>
            <strong>Local-first pipeline:</strong> <code>fake-shell</code> → <code>cleaner</code> →{" "}
            <code>MiniLM + transition_matrix.json</code> ({dataset.sourceLabel})
          </span>
        </div>
        <button type="button" className="text-link" onClick={() => onNavigate("containment")}>
          <span>Inspect containment controls</span>
          <ArrowUpRight size={15} aria-hidden="true" />
        </button>
      </footer>
    </>
  );
}
