import { ArrowRight, CheckCircle2, Lock, Server, ShieldAlert, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { CONTAINMENT_CONTROLS } from "../data/sampleTelemetry";

export function ContainmentView() {
  const [profile, setProfile] = useState<"local" | "research">("local");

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

        <div className="segmented-tabs" role="tablist" aria-label="Compose deployment profile">
          <button
            type="button"
            role="tab"
            aria-selected={profile === "local"}
            className={`seg-tab ${profile === "local" ? "seg-tab--active" : ""}`}
            onClick={() => setProfile("local")}
          >
            Local loopback
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={profile === "research"}
            className={`seg-tab ${profile === "research" ? "seg-tab--active" : ""}`}
            onClick={() => setProfile("research")}
          >
            Research VM
          </button>
        </div>
      </div>

      <article className="panel pipeline-diagram">
        <div className="panel__head">
          <div>
            <h2>Isolation boundary map</h2>
            <p className="panel-explainer">
              {profile === "local"
                ? "Default docker-compose.yml binds SSH exclusively to 127.0.0.1:2222 for safe local testing."
                : "docker-compose.research.yml binds a dedicated lab VM interface and requires DOCKER-USER / nftables egress blocking."}
            </p>
          </div>
          <span className="mono-badge">
            {profile === "local" ? "127.0.0.1:2222 -> :22" : "${BLACKSPIDER_RESEARCH_BIND_IP:-0.0.0.0}:2222"}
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
