import { Binary, Check, Copy, Globe, KeyRound, Search, Terminal } from "lucide-react";
import { useMemo, useState } from "react";
import { formatUtcStamp } from "../data/sampleTelemetry";
import type { AuthEventRecord, CommandTelemetry, NetworkAttemptRecord } from "../types/telemetry";

interface EvidenceViewProps {
  events: CommandTelemetry[];
  authEvents: AuthEventRecord[];
  networkAttempts: NetworkAttemptRecord[];
  onInspectEvent: (event: CommandTelemetry) => void;
}

export function EvidenceView({ events, authEvents, networkAttempts, onInspectEvent }: EvidenceViewProps) {
  const [activeTab, setActiveTab] = useState<"decoded" | "syscalls" | "network" | "auth" | "jsonl">("decoded");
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
        ev.src_ip.toLowerCase().includes(q) ||
        (ev.command_id && ev.command_id.toLowerCase().includes(q))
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

  const filteredNetwork = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return networkAttempts;
    return networkAttempts.filter(n =>
      [n.dst_ip, n.dst_host, n.dns_query, n.protocol, n.process, n.outcome, n.session_id, n.command_id, n.result]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(q)
    );
  }, [networkAttempts, query]);

  const filteredAuth = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return authEvents;
    return authEvents.filter(a =>
      [a.src_ip, a.username, a.auth_result, a.auth_method, a.session_id, a.event_id, a.reason]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(q)
    );
  }, [authEvents, query]);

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
            Inspect cleaned command lifecycles (<code>command_telemetry.jsonl</code>), Base64/Hex diffs,{" "}
            <code>clean_syscalls.jsonl</code> <code>TraceEnvelope</code>s, blocked egress (<code>network_attempts.jsonl</code>),
            and SSH auth telemetry (<code>auth_events.jsonl</code>).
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
            Commands ({events.length})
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
            aria-selected={activeTab === "network"}
            className={`seg-tab ${activeTab === "network" ? "seg-tab--active" : ""}`}
            onClick={() => setActiveTab("network")}
          >
            Network ({networkAttempts.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "auth"}
            className={`seg-tab ${activeTab === "auth" ? "seg-tab--active" : ""}`}
            onClick={() => setActiveTab("auth")}
          >
            Auth ({authEvents.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "jsonl"}
            className={`seg-tab ${activeTab === "jsonl" ? "seg-tab--active" : ""}`}
            onClick={() => setActiveTab("jsonl")}
          >
            JSONL
          </button>
        </div>
      </div>

      <article className="panel">
        <p className="tab-guide">
          {activeTab === "decoded" &&
            "Cleaned shell commands with Base64/Hex decoding, exit codes, and trace lifecycle status."}
          {activeTab === "syscalls" &&
            "Kernel-level strace -f system calls grouped by process, file, and network activity."}
          {activeTab === "network" &&
            "Denied outbound connections and DNS sinkhole attempts captured from syscalls and host firewall."}
          {activeTab === "auth" &&
            "OpenSSH login attempts, brute-force failures, and session open/close correlation records."}
          {activeTab === "jsonl" &&
            "Raw structured JSONL event records for export, auditing, or external SIEM ingestion."}
        </p>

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
                  : activeTab === "network"
                    ? "Filter by DNS query, dst IP, protocol, process, or outcome…"
                    : activeTab === "auth"
                      ? "Filter by username, source IP, result, or session…"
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
                  <code>{ev.command_id ?? ev.session_id}</code>
                  <span>{ev.src_ip}</span>
                  {ev.trace_status && <span className="mono-badge">{ev.trace_status}</span>}
                  {ev.exit_code !== undefined && ev.exit_code !== null && (
                    <span className="mono-badge">exit {ev.exit_code}</span>
                  )}
                  {ev.duration_ms !== undefined && <span className="mono-badge">{ev.duration_ms} ms</span>}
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

        {activeTab === "network" && (
          <div className="evidence-list">
            {filteredNetwork.length === 0 ? (
              <div className="empty-state">
                <Globe size={20} aria-hidden="true" />
                <p>No outbound network or DNS attempts recorded in this dataset.</p>
              </div>
            ) : (
              filteredNetwork.map((net, idx) => (
                <div key={`${net.ts}-${idx}`} className="evidence-item">
                  <div className="evidence-item__meta">
                    <span className={`severity severity--${net.outcome === "policy_allowed" ? "low" : "high"}`}>
                      {net.outcome}
                    </span>
                    <span>{formatUtcStamp(net.ts)}</span>
                    <span className="mono-badge">{net.source}</span>
                    <span className="mono-badge">{net.protocol}</span>
                    {net.process && <code>{net.process}{net.pid ? `[${net.pid}]` : ""}</code>}
                    {net.command_id && <code>{net.command_id}</code>}
                  </div>
                  <div className="evidence-item__code">
                    <pre className="code-frame">
                      <code>
                        {net.dns_query
                          ? `DNS ${net.dns_qtype ?? "A"} ${net.dns_query} -> ${net.dst_ip}:${net.dst_port ?? 53}`
                          : `${net.syscall} -> ${net.dst_host ? `${net.dst_host} (${net.dst_ip})` : net.dst_ip}${net.dst_port ? `:${net.dst_port}` : ""}`}
                        {net.result ? ` | ${net.result}` : ""}
                      </code>
                    </pre>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === "auth" && (
          <div className="evidence-list">
            {filteredAuth.length === 0 ? (
              <div className="empty-state">
                <KeyRound size={20} aria-hidden="true" />
                <p>No SSH authentication events recorded in this dataset.</p>
              </div>
            ) : (
              filteredAuth.map(auth => (
                <div key={auth.event_id} className="evidence-item">
                  <div className="evidence-item__meta">
                    <span
                      className={`severity severity--${
                        auth.auth_result === "success"
                          ? "high"
                          : auth.auth_result === "failed"
                            ? "medium"
                            : "low"
                      }`}
                    >
                      {auth.auth_result}
                    </span>
                    <span>{formatUtcStamp(auth.ts)}</span>
                    <code>{auth.src_ip ?? "local"}{auth.src_port ? `:${auth.src_port}` : ""}</code>
                    <code>user={auth.username ?? "?"}</code>
                    {auth.auth_method && <span className="mono-badge">{auth.auth_method}</span>}
                    {auth.invalid_user && <span className="decoded-badge">invalid_user</span>}
                    {auth.session_id && <code>session {auth.session_id}</code>}
                    {auth.duration_ms !== undefined && <span className="mono-badge">{auth.duration_ms} ms</span>}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === "jsonl" && (
          <div className="jsonl-list">
            {filteredEvents.map(ev => (
              <div key={ev.id} className="jsonl-card">
                <div className="jsonl-card__head">
                  <code>{ev.command_id ?? ev.session_id} · {ev.cmd}</code>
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
