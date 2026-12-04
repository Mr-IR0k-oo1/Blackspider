import { Binary, Check, Copy, Search, Terminal } from "lucide-react";
import { useMemo, useState } from "react";
import { formatUtcStamp } from "../data/sampleTelemetry";
import type { CommandTelemetry } from "../types/telemetry";

interface EvidenceViewProps {
  events: CommandTelemetry[];
  onInspectEvent: (event: CommandTelemetry) => void;
}

export function EvidenceView({ events, onInspectEvent }: EvidenceViewProps) {
  const [activeTab, setActiveTab] = useState<"decoded" | "syscalls" | "jsonl">("decoded");
  const [query, setQuery] = useState("");
  const [syscallCategory, setSyscallCategory] = useState<"all" | "process" | "file" | "network">("all");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const filteredEvents = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return events;
    return events.filter(
      ev =>
        ev.cmd.toLowerCase().includes(q) ||
        (ev.raw && ev.raw.toLowerCase().includes(q)) ||
        ev.session_id.toLowerCase().includes(q) ||
        ev.src_ip.toLowerCase().includes(q)
    );
  }, [events, query]);

  const syscallEntries = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list: Array<{ event: CommandTelemetry; pid: number; syscall: string; args: string; result: string; category: string }> = [];
    for (const ev of events) {
      for (const sc of ev.syscalls) {
        if (syscallCategory !== "all" && sc.category !== syscallCategory) continue;
        if (
          q &&
          !sc.syscall.toLowerCase().includes(q) &&
          !sc.args.toLowerCase().includes(q) &&
          !ev.cmd.toLowerCase().includes(q)
        ) {
          continue;
        }
        list.push({ event: ev, ...sc });
      }
    }
    return list;
  }, [events, query, syscallCategory]);

  async function handleCopy(id: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(null), 2200);
    } catch {
      setCopiedId(null);
    }
  }

  return (
    <section className="evidence-layout" aria-label="Forensic evidence artifacts">
      <div className="view-header">
        <div>
          <h1>Forensic evidence &amp; cleaner artifacts</h1>
          <p className="masthead__lede">
            Inspect cleaned commands (<code>clean_events.jsonl</code>), Base64/Hex decoding diffs,{" "}
            <code>clean_syscalls.log</code> traces, and intent JSONL records.
          </p>
        </div>

        <div className="segmented-tabs" role="tablist" aria-label="Evidence artifact type">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "decoded"}
            className={`seg-tab ${activeTab === "decoded" ? "seg-tab--active" : ""}`}
            onClick={() => setActiveTab("decoded")}
          >
            Clean commands
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "syscalls"}
            className={`seg-tab ${activeTab === "syscalls" ? "seg-tab--active" : ""}`}
            onClick={() => setActiveTab("syscalls")}
          >
            Syscalls
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "jsonl"}
            className={`seg-tab ${activeTab === "jsonl" ? "seg-tab--active" : ""}`}
            onClick={() => setActiveTab("jsonl")}
          >
            JSONL records
          </button>
        </div>
      </div>

      <article className="panel">
        <div className="filter-bar">
          <label className="inline-search">
            <Search size={14} aria-hidden="true" />
            <span className="sr-only">Search evidence</span>
            <input
              type="search"
              value={query}
              onChange={e => setQuery(e.target.value)}
              placeholder={
                activeTab === "syscalls"
                  ? "Filter by syscall name, path, IP, or command…"
                  : "Filter by command, raw payload, IP, or session…"
              }
            />
          </label>

          {activeTab === "syscalls" && (
            <div className="segmented-tabs" role="tablist" aria-label="Filter syscall category">
              {(["all", "process", "file", "network"] as const).map(cat => (
                <button
                  key={cat}
                  type="button"
                  role="tab"
                  aria-selected={syscallCategory === cat}
                  className={`seg-tab ${syscallCategory === cat ? "seg-tab--active" : ""}`}
                  onClick={() => setSyscallCategory(cat)}
                >
                  {cat}
                </button>
              ))}
            </div>
          )}
        </div>

        {activeTab === "decoded" && (
          <div className="evidence-list">
            {filteredEvents.map(ev => (
              <div key={ev.id} className="evidence-item">
                <div className="evidence-item__meta">
                  <span className={`severity severity--${ev.severity}`}>{ev.severity}</span>
                  <span>{formatUtcStamp(ev.command_ts)}</span>
                  <code>{ev.session_id}</code>
                  <span>{ev.src_ip}</span>
                  {ev.raw && (
                    <span className="decoded-badge">
                      <Binary size={11} aria-hidden="true" /> Decoded {ev.encoding}
                    </span>
                  )}
                </div>
                <div className="evidence-item__code">
                  <pre className="code-frame">
                    <code>{ev.cmd}</code>
                  </pre>
                  {ev.raw && (
                    <div className="decoded-diff">
                      <span>Raw typed payload:</span>
                      <code>{ev.raw}</code>
                    </div>
                  )}
                </div>
                <div className="evidence-item__actions">
                  <button
                    type="button"
                    className="quiet-button quiet-button--compact"
                    onClick={() => void handleCopy(ev.id, ev.cmd)}
                  >
                    {copiedId === ev.id ? <Check size={13} /> : <Copy size={13} />}
                    <span>{copiedId === ev.id ? "Copied" : "Copy"}</span>
                  </button>
                  <button
                    type="button"
                    className="quiet-button quiet-button--compact"
                    onClick={() => onInspectEvent(ev)}
                  >
                    <span>Inspect</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {activeTab === "syscalls" && (
          <div className="syscall-table">
            {syscallEntries.length === 0 ? (
              <div className="empty-state">
                <Terminal size={20} aria-hidden="true" />
                <p>No syscall lines matched your filter.</p>
              </div>
            ) : (
              syscallEntries.map((entry, idx) => (
                <button
                  key={`${entry.event.id}-${idx}`}
                  type="button"
                  className={`syscall-row syscall-row--clickable syscall-row--${entry.category}`}
                  onClick={() => onInspectEvent(entry.event)}
                >
                  <span className="syscall-pid">{entry.pid || "—"}</span>
                  <span className="syscall-cmd-ref">{entry.event.cmd}</span>
                  <code className="syscall-call">
                    <strong>{entry.syscall}</strong>({entry.args})
                  </code>
                  <span className={`syscall-res ${entry.result.startsWith("-1") ? "syscall-res--err" : ""}`}>
                    = {entry.result}
                  </span>
                </button>
              ))
            )}
          </div>
        )}

        {activeTab === "jsonl" && (
          <div className="jsonl-list">
            {filteredEvents.map(ev => (
              <div key={ev.id} className="jsonl-card">
                <div className="jsonl-card__head">
                  <code>{ev.session_id} · {ev.cmd}</code>
                  <button
                    type="button"
                    className="quiet-button quiet-button--compact"
                    onClick={() => void handleCopy(`json-${ev.id}`, ev.raw_jsonl)}
                  >
                    {copiedId === `json-${ev.id}` ? <Check size={13} /> : <Copy size={13} />}
                    <span>{copiedId === `json-${ev.id}` ? "Copied" : "Copy JSON"}</span>
                  </button>
                </div>
                <pre className="code-frame code-frame--scroll">
                  <code>{ev.raw_jsonl}</code>
                </pre>
              </div>
            ))}
          </div>
        )}
      </article>
    </section>
  );
}
