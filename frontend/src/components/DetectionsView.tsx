import { ArrowRight, ChevronRight, ShieldAlert } from "lucide-react";
import { useMemo } from "react";
import { cleanMitreDescription, compareSeverity, formatUtcStamp, MITRE_TACTICS, tacticName, tacticTone } from "../data/sampleTelemetry";
import type { CommandTelemetry, DetectionRecord } from "../types/telemetry";

const KILL_CHAIN_TACTICS = [
  "TA0001",
  "TA0002",
  "TA0003",
  "TA0004",
  "TA0005",
  "TA0006",
  "TA0007",
  "TA0008",
  "TA0009",
  "TA0010",
  "TA0011",
  "TA0040",
] as const;

interface DetectionsViewProps {
  events: CommandTelemetry[];
  detections: DetectionRecord[];
  onInspectEvent: (event: CommandTelemetry) => void;
  onOpenSession: (sessionId: string) => void;
}

export function DetectionsView({ events, detections, onInspectEvent, onOpenSession }: DetectionsViewProps) {
  const orderedDetections = useMemo(
    () =>
      [...detections].sort(
        (a, b) => compareSeverity(a.severity, b.severity) || b.confidence - a.confidence || b.ts.localeCompare(a.ts)
      ),
    [detections]
  );

  const eventByCmdId = useMemo(() => {
    const map = new Map<string, CommandTelemetry>();
    for (const ev of events) {
      if (ev.command_id) map.set(ev.command_id, ev);
      map.set(ev.id, ev);
    }
    return map;
  }, [events]);

  const tacticCards = useMemo(() => {
    const map = new Map<
      string,
      {
        id: string;
        name: string;
        events: CommandTelemetry[];
        confSum: number;
        nextEdges: Map<string, number>;
      }
    >();

    for (const ev of events) {
      const entry = map.get(ev.predicted_tactic_id) ?? {
        id: ev.predicted_tactic_id,
        name: ev.predicted_tactic_name,
        events: [],
        confSum: 0,
        nextEdges: new Map<string, number>(),
      };
      entry.events.push(ev);
      entry.confSum += ev.confidence;
      for (const next of ev.likely_next_tactics) {
        const cur = entry.nextEdges.get(next.tactic_id) ?? 0;
        entry.nextEdges.set(next.tactic_id, Math.max(cur, next.probability));
      }
      map.set(ev.predicted_tactic_id, entry);
    }

    return [...map.values()].sort((a, b) => b.events.length - a.events.length);
  }, [events]);

  const techniques = useMemo(() => {
    const map = new Map<
      string,
      {
        id: string;
        name: string;
        description: string;
        tacticId: string;
        tacticName: string;
        matches: CommandTelemetry[];
      }
    >();

    for (const ev of events) {
      for (const tech of ev.possible_techniques) {
        const cur = map.get(tech.technique_id) ?? {
          id: tech.technique_id,
          name: tech.name,
          description: tech.description,
          tacticId: ev.predicted_tactic_id,
          tacticName: ev.predicted_tactic_name,
          matches: [],
        };
        cur.matches.push(ev);
        map.set(tech.technique_id, cur);
      }
    }

    return [...map.values()].sort((a, b) => b.matches.length - a.matches.length);
  }, [events]);

  return (
    <section className="detections-layout" aria-label="Behavioral and MITRE ATT&CK detections">
      <div className="view-header">
        <div>
          <h1>Behavioral rules &amp; MITRE ATT&amp;CK intent</h1>
          <p className="masthead__lede">
            Correlated deterministic detections (<code>detections.jsonl</code>, pinned ATT&amp;CK Linux v15.1) paired
            with command-level MiniLM tactic forecasts (<code>intent_output_log.jsonl</code>).
          </p>
        </div>
        <span className="mono-badge">
          {orderedDetections.length} rule detections · {tacticCards.length}/12 tactics · {techniques.length} techniques
        </span>
      </div>

      <article className="panel">
        <div className="panel__head">
          <div>
            <h2>12-Tactic ATT&amp;CK coverage</h2>
            <p className="panel-explainer">
              Kill-chain view of all 12 Linux tactics supported by the MiniLM intent classifier. Highlighted cells were
              observed in this dataset.
            </p>
          </div>
          <span className="mono-badge">{tacticCards.length} of 12 observed</span>
        </div>
        <div className="coverage-grid">
          {KILL_CHAIN_TACTICS.map(tid => {
            const matched = tacticCards.find(c => c.id === tid);
            const count = matched?.events.length ?? 0;
            return (
              <div key={tid} className={`coverage-cell ${count > 0 ? "coverage-cell--active" : ""}`}>
                <div className="coverage-cell__top">
                  <span>{tid}</span>
                  <strong>{count > 0 ? `${count} cmd${count === 1 ? "" : "s"}` : "—"}</strong>
                </div>
                <span className="coverage-cell__name">{MITRE_TACTICS[tid]?.name ?? tid}</span>
              </div>
            );
          })}
        </div>
      </article>

      {orderedDetections.length > 0 && (
        <article className="panel">
          <div className="panel__head">
            <div>
              <h2>Deterministic behavioral detections</h2>
              <p className="panel-explainer">
                Multi-modality rules corroborating SSH auth, command lifecycles, <code>strace</code> traces, and
                denied outbound network attempts.
              </p>
            </div>
            <span className="mono-badge">
              <ShieldAlert size={13} aria-hidden="true" /> {orderedDetections[0]?.mitre_data_version ?? "ATT&CK v15.1"}
            </span>
          </div>

          <div className="technique-table">
            {orderedDetections.map(det => {
              const linkedCmd = det.evidence
                .map(e => (e.command_id ? eventByCmdId.get(e.command_id) : eventByCmdId.get(e.event_id)))
                .find((c): c is CommandTelemetry => Boolean(c));
              return (
                <div key={det.detection_id} className="technique-table__row">
                  <div className="technique-table__info">
                    <div className="technique-table__title">
                      <span className={`severity severity--${det.severity}`}>{det.severity}</span>
                      <code>{det.rule_id}</code>
                      <strong>{det.title}</strong>
                      <span className="mono-badge">
                        {(det.confidence * 100).toFixed(0)}% · {det.confidence_tier}
                      </span>
                      {det.tactic_ids.map(tid => (
                        <span key={tid} className="mono-badge">{tid}</span>
                      ))}
                      {det.technique_ids.map(tech => (
                        <code key={tech}>{tech}</code>
                      ))}
                    </div>
                    <p>{det.confidence_rationale}</p>
                    <p className="muted-caption">
                      {formatUtcStamp(det.ts)} · {det.campaign_key}
                      {det.session_id ? ` · session ${det.session_id}` : ""} · {det.attribution_specificity}
                    </p>
                  </div>
                  <div className="technique-table__commands">
                    {linkedCmd && (
                      <button
                        type="button"
                        className="quiet-button quiet-button--compact"
                        onClick={() => onInspectEvent(linkedCmd)}
                      >
                        <code>{linkedCmd.cmd}</code>
                      </button>
                    )}
                    {det.session_id && (
                      <button
                        type="button"
                        className="quiet-button quiet-button--compact"
                        onClick={() => onOpenSession(det.session_id!)}
                      >
                        <span>Session replay</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </article>
      )}

      <div className="tactic-grid">
        {tacticCards.map(card => {
          const avgConf = card.events.length > 0 ? Math.round((card.confSum / card.events.length) * 100) : 0;
          const topNext = [...card.nextEdges.entries()].sort((a, b) => b[1] - a[1]).slice(0, 2);
          return (
            <article key={card.id} className="panel tactic-card">
              <div className="tactic-card__head">
                <span className={`tactic-swatch tactic-${tacticTone(card.id)}`} />
                <code>{card.id}</code>
                <span className="tactic-card__count">{card.events.length} cmds</span>
              </div>
              <h2>{card.name}</h2>
              <p className="tactic-card__conf">Mean classifier confidence: {avgConf}%</p>
              {topNext.length > 0 && (
                <div className="tactic-card__next">
                  <span>Likely next:</span>
                  {topNext.map(([tid, prob]) => (
                    <span key={tid} className="mini-next">
                      <ArrowRight size={11} aria-hidden="true" /> {tid} {Math.round(prob * 100)}%
                    </span>
                  ))}
                </div>
              )}
              <div className="tactic-card__examples">
                {card.events.slice(0, 2).map(ev => (
                  <button
                    key={ev.id}
                    type="button"
                    className="mini-cmd-btn"
                    onClick={() => onInspectEvent(ev)}
                  >
                    <code>{ev.cmd}</code>
                    <ChevronRight size={13} aria-hidden="true" />
                  </button>
                ))}
              </div>
            </article>
          );
        })}
      </div>

      <article className="panel">
        <div className="panel__head">
          <div>
            <h2>Matched ATT&amp;CK Linux techniques</h2>
            <p className="panel-explainer">
              Select a matched command to inspect full probability scores and raw telemetry.
            </p>
          </div>
        </div>

        <div className="technique-table">
          {techniques.map(tech => (
            <div key={tech.id} className="technique-table__row">
              <div className="technique-table__info">
                <div className="technique-table__title">
                  <code>{tech.id}</code>
                  <strong>{tech.name}</strong>
                  <span className="mono-badge">
                    {tech.tacticId} · {tech.tacticName}
                  </span>
                </div>
                {tech.description && <p>{cleanMitreDescription(tech.description)}</p>}
              </div>
              <div className="technique-table__commands">
                {tech.matches.map(ev => (
                  <button
                    key={ev.id}
                    type="button"
                    className="quiet-button quiet-button--compact"
                    onClick={() => onInspectEvent(ev)}
                  >
                    <code>{ev.cmd}</code>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      </article>
    </section>
  );
}
