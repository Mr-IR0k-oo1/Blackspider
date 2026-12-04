import { ArrowRight, ChevronRight } from "lucide-react";
import { useMemo } from "react";
import { tacticName, tacticTone } from "../data/sampleTelemetry";
import type { CommandTelemetry } from "../types/telemetry";

interface DetectionsViewProps {
  events: CommandTelemetry[];
  onInspectEvent: (event: CommandTelemetry) => void;
}

export function DetectionsView({ events, onInspectEvent }: DetectionsViewProps) {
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
    <section className="detections-layout" aria-label="MITRE ATT&CK detections">
      <div className="view-header">
        <div>
          <h1>MITRE ATT&amp;CK intent detections</h1>
          <p className="masthead__lede">
            Aggregated tactic classifications, Markov transition probabilities, and Linux ATT&amp;CK techniques mapped
            from <code>enterprise-attack.json</code>.
          </p>
        </div>
        <span className="mono-badge">{techniques.length} techniques observed</span>
      </div>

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
                {tech.description && <p>{tech.description}</p>}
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
