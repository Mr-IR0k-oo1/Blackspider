import { ArrowRight, CheckCircle2, HardDrive, Lock, Server, ShieldAlert, ShieldCheck } from "lucide-react";
import { CONTAINMENT_CONTROLS } from "../data/sampleTelemetry";
import type { StorageStatusSummary } from "../types/telemetry";

interface ContainmentViewProps {
  storageStatus?: StorageStatusSummary;
  sourceLabel?: string;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ContainmentView({ storageStatus, sourceLabel }: ContainmentViewProps) {
  return (
    <section className="containment-layout" aria-label="Containment and hardening posture">
      <div className="view-header">
        <div>
          <h1>Containment &amp; sandbox posture</h1>
          <p className="masthead__lede">
            BlackSpider executes attacker commands inside an instrumented container, so containment rests on explicit
            Docker, OpenSSH, and host firewall boundaries.
          </p>
        </div>

        <span className="mono-badge">Research VM · docker-compose.yml</span>
      </div>

      <article className="panel pipeline-diagram">
        <div className="panel__head">
          <div>
            <h2>Isolation boundary map</h2>
            <p className="panel-explainer">
              <code>docker-compose.yml</code> binds SSH on the isolated Research VM interface and requires{" "}
              <code>DOCKER-USER</code> / <code>nftables</code> default-deny egress blocking.
            </p>
          </div>
          <span className="mono-badge">
            {"${BLACKSPIDER_RESEARCH_BIND_IP:-0.0.0.0}:2222 -> :22"}
          </span>
        </div>

        <div className="arch-flow">
          <div className="arch-node">
            <div className="arch-node__top">
              <Server size={16} aria-hidden="true" />
              <strong>honeypot</strong>
            </div>
            <span>OpenSSH + fake-shell (/usr/local/bin/bash)</span>
            <code>read_only: true · pids_limit 100 · strace -f</code>
          </div>

          <ArrowRight size={18} className="arch-arrow" aria-hidden="true" />

          <div className="arch-node arch-node--volume">
            <div className="arch-node__top">
              <Lock size={16} aria-hidden="true" />
              <strong>honeypot_logs</strong>
            </div>
            <span>/var/log/sysstat (events.jsonl, syscalls.jsonl &amp; auth.jsonl)</span>
            <code>0662 events/syscalls · 0640 auth &amp; rotated · :ro to agent</code>
          </div>

          <ArrowRight size={18} className="arch-arrow" aria-hidden="true" />

          <div className="arch-node arch-node--safe">
            <div className="arch-node__top">
              <ShieldCheck size={16} aria-hidden="true" />
              <strong>comm-agent</strong>
            </div>
            <span>blackspider cleaner + MiniLM intent pipeline</span>
            <code>network_mode: none · UID 10001 · cap_drop ALL</code>
          </div>
        </div>
      </article>

      <div className="controls-grid">
        {CONTAINMENT_CONTROLS.map(item => (
          <article key={item.id} className="panel control-card">
            <div className="control-card__head">
              <span className={`control-status control-status--${item.status}`}>
                {item.status === "enforced" ? (
                  <CheckCircle2 size={14} aria-hidden="true" />
                ) : (
                  <ShieldAlert size={14} aria-hidden="true" />
                )}
                <span>{item.status === "enforced" ? "Enforced in config" : "Host / profile policy"}</span>
              </span>
              <code>{item.scope}</code>
            </div>
            <h3>{item.control}</h3>
            <p className="control-card__val">
              <code>{item.enforcedValue}</code>
            </p>
            <p className="control-card__detail">{item.detail}</p>
          </article>
        ))}
      </div>

      {storageStatus && (
        <article className="panel">
          <div className="panel__head">
            <div>
              <h2>
                <HardDrive size={16} aria-hidden="true" style={{ display: "inline", verticalAlign: "-2px", marginRight: 6 }} />
                Storage &amp; retention posture
              </h2>
              <p className="panel-explainer">
                Bounded disk budget telemetry ({sourceLabel ?? "active dataset"}) · policy{" "}
                <code>{storageStatus.limit_policy}</code>
              </p>
            </div>
            <span
              className={`severity severity--${
                storageStatus.any_writes_halted
                  ? "critical"
                  : storageStatus.any_limit_reached
                    ? "high"
                    : "low"
              }`}
            >
              {storageStatus.any_writes_halted
                ? "writes halted"
                : storageStatus.any_limit_reached
                  ? "limit reached"
                  : "healthy"}
            </span>
          </div>

          <div className="controls-grid">
            {storageStatus.agent_output && (
              <div className="panel control-card">
                <div className="control-card__head">
                  <code>agent_output</code>
                  <span className="muted-caption">{storageStatus.agent_output.usage_pct.toFixed(1)}% used</span>
                </div>
                <h3>Cleaned telemetry &amp; detections</h3>
                <p className="control-card__val">
                  <code>
                    {formatBytes(storageStatus.agent_output.total_bytes)} /{" "}
                    {formatBytes(storageStatus.agent_output.budget_bytes)}
                  </code>
                </p>
                <div className="meter" style={{ marginTop: 8 }}>
                  <span
                    className="tactic-teal"
                    style={{ width: `${Math.min(100, Math.max(2, storageStatus.agent_output.usage_pct))}%` }}
                  />
                </div>
              </div>
            )}
            {storageStatus.raw_logs && (
              <div className="panel control-card">
                <div className="control-card__head">
                  <code>raw_logs</code>
                  <span className="muted-caption">{storageStatus.raw_logs.usage_pct.toFixed(1)}% used</span>
                </div>
                <h3>Honeypot raw spool</h3>
                <p className="control-card__val">
                  <code>
                    {formatBytes(storageStatus.raw_logs.total_bytes)} /{" "}
                    {formatBytes(storageStatus.raw_logs.budget_bytes)}
                  </code>
                </p>
                <div className="meter" style={{ marginTop: 8 }}>
                  <span
                    className="tactic-amber"
                    style={{ width: `${Math.min(100, Math.max(2, storageStatus.raw_logs.usage_pct))}%` }}
                  />
                </div>
              </div>
            )}
          </div>
        </article>
      )}

      <article className="panel notice-panel">
        <div className="notice-panel__row">
          <ShieldAlert size={18} aria-hidden="true" />
          <div>
            <strong>Boundary reminder for research VMs</strong>
            <p>
              <code>honeynet</code> is a bridge network; <code>curl</code>, <code>wget</code>, <code>python3</code>,
              and <code>nc</code> remain present inside the decoy. Always enforce outbound blocks (internet, RFC1918,
              <code>169.254.0.0/16</code>, DNS) at the VM or host firewall before accepting external connections.
            </p>
          </div>
        </div>
      </article>
    </section>
  );
}
