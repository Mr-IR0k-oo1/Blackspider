import {
  Activity,
  Check,
  ChevronRight,
  CircleAlert,
  Download,
  Menu,
  Radar,
  RefreshCw,
  Search,
  ShieldCheck,
  Terminal,
  Upload,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import blackspiderMark from "./blackspider-mark.svg";
import { CommandPalette } from "./components/CommandPalette";
import { ContainmentView } from "./components/ContainmentView";
import { DetectionsView } from "./components/DetectionsView";
import { EventInspector } from "./components/EventInspector";
import { EvidenceView } from "./components/EvidenceView";
import { OverviewView } from "./components/OverviewView";
import { SessionsView } from "./components/SessionsView";
import { TelemetryImportDialog } from "./components/TelemetryImportDialog";
import { createEmptyDataset, formatUtcTime, parseTelemetryBundle, type RawTelemetryBundle } from "./data/sampleTelemetry";
import type { CommandTelemetry, NavSection, TelemetryDataset } from "./types/telemetry";
import "./index.css";

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof Radar }> = [
  { id: "overview", label: "Overview", icon: Radar },
  { id: "sessions", label: "Sessions", icon: Activity },
  { id: "detections", label: "Detections", icon: CircleAlert },
  { id: "evidence", label: "Evidence", icon: Terminal },
  { id: "containment", label: "Containment", icon: ShieldCheck },
];

export function App() {
  const [dataset, setDataset] = useState<TelemetryDataset>(() => createEmptyDataset());
  const [activeSection, setActiveSection] = useState<NavSection>("overview");
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [inspectedEvent, setInspectedEvent] = useState<CommandTelemetry | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [exported, setExported] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const loadLocalStream = useCallback(async (mode: "agent_output" | "fixture", silent = false) => {
    if (!silent) setRefreshing(true);
    try {
      const endpoint = mode === "fixture" ? "/api/telemetry?source=fixture" : "/api/telemetry";
      const res = await fetch(endpoint);
      if (!res.ok) return;
      const data = (await res.json()) as {
        available?: boolean;
        files?: RawTelemetryBundle;
      };
      if (!data.available || !data.files) return;
      const next = parseTelemetryBundle({
        ...data.files,
        source: "local-api",
        sourceLabel: mode === "fixture" ? "Correlated fixture (fixtures/analyst_sample)" : "Local agent_output/ stream",
      });
      if (next.events.length > 0 || next.detections.length > 0 || next.authEvents.length > 0) {
        setDataset(next);
        setSelectedSessionId(prev => prev ?? next.sessions[0]?.session_id ?? null);
      }
    } catch {
      // Silent fallback to built-in sample when serving static dist/
    } finally {
      if (!silent) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadLocalStream("agent_output", true);
    if (dataset.source === "live-idle" || (dataset.source === "local-api" && !dataset.sourceLabel.includes("fixture"))) {
      const id = window.setInterval(() => {
        void loadLocalStream("agent_output", true);
      }, 3000);
      return () => window.clearInterval(id);
    }
    return undefined;
  }, [dataset.source, dataset.sourceLabel, loadLocalStream]);

  const activeSessionCount = useMemo(
    () => dataset.sessions.filter(s => s.active).length || dataset.sessions.length,
    [dataset.sessions]
  );

  const latestEventTime = useMemo(() => {
    const first = dataset.events[0];
    return first ? `${formatUtcTime(first.command_ts)} UTC` : "No events";
  }, [dataset.events]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen(prev => !prev);
      } else if (
        e.key === "/" &&
        !paletteOpen &&
        !importOpen &&
        !inspectedEvent &&
        !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)
      ) {
        e.preventDefault();
        setPaletteOpen(true);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [importOpen, inspectedEvent, paletteOpen]);

  function navigateTo(section: NavSection) {
    setActiveSection(section);
    setMobileNavOpen(false);
  }

  function openSession(sessionId: string) {
    setSelectedSessionId(sessionId);
    setActiveSection("sessions");
    setMobileNavOpen(false);
  }

  function exportSnapshot() {
    const payload = {
      exported_at: new Date().toISOString(),
      source: dataset.source,
      host: dataset.hostLabel,
      sessions: dataset.sessions.length,
      detections: dataset.detections,
      network_attempts: dataset.networkAttempts,
      auth_events: dataset.authEvents,
      events: dataset.events.map(({ raw_jsonl: _raw, ...rest }) => rest),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `blackspider-telemetry-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
    setExported(true);
    window.setTimeout(() => setExported(false), 2400);
  }

  const activeNavTitle = NAV_ITEMS.find(item => item.id === activeSection)?.label ?? "Overview";

  return (
    <div className="console-shell">
      <aside className={`side-rail ${mobileNavOpen ? "side-rail--open" : ""}`} aria-label="Primary navigation">
        <div className="side-rail__head">
          <div className="brand-mark">
            <img src={blackspiderMark} alt="" width={24} height={24} />
            <div>
              <span className="brand-mark__name">BLACKSPIDER</span>
              <span className="brand-mark__sub">SSH DECOY CONSOLE</span>
            </div>
          </div>
          <button
            type="button"
            className="icon-button mobile-only-close"
            aria-label="Close navigation menu"
            onClick={() => setMobileNavOpen(false)}
          >
            <X size={17} />
          </button>
        </div>

        <nav className="nav-list" aria-label="Console sections">
          {NAV_ITEMS.map(item => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={isActive ? "page" : undefined}
                className={`nav-item ${isActive ? "nav-item--active" : ""}`}
                onClick={() => navigateTo(item.id)}
              >
                <Icon size={17} aria-hidden="true" />
                <span>{item.label}</span>
                {item.id === "sessions" && <span className="nav-count">{activeSessionCount}</span>}
                {item.id === "detections" && (
                  <span className="nav-count">{dataset.detections.length || dataset.events.length}</span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="rail-footer">
          <div className="rail-source">
            <span className={`status-dot ${dataset.source === "live-idle" ? "status-dot--amber" : ""}`} />
            <div>
              <strong>{dataset.source === "live-idle" ? "Waiting for telemetry" : "Live JSONL loaded"}</strong>
              <small>{dataset.hostLabel} · {dataset.events.length} cmds</small>
            </div>
          </div>
          <button type="button" className="quiet-button rail-load-btn" onClick={() => setImportOpen(true)}>
            <Upload size={14} aria-hidden="true" />
            <span>Load logs</span>
          </button>
        </div>
      </aside>

      {mobileNavOpen && (
        <div
          className="mobile-rail-scrim"
          role="presentation"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      <div className="workspace">
        <header className="topbar">
          <div className="topbar__left">
            <button
              type="button"
              className="icon-button mobile-menu-btn"
              aria-label="Open navigation menu"
              onClick={() => setMobileNavOpen(true)}
            >
              <Menu size={18} />
            </button>
            <div className="breadcrumb">
              <span>{dataset.hostLabel}</span>
              <ChevronRight size={14} aria-hidden="true" />
              <strong>{activeNavTitle}</strong>
            </div>
          </div>

          <button
            type="button"
            className="search-pill"
            aria-label="Search commands, sessions, and techniques (Ctrl+K)"
            onClick={() => setPaletteOpen(true)}
          >
            <Search size={14} aria-hidden="true" />
            <span className="search-pill__text">Jump to session, command, or TA ID…</span>
            <span className="search-pill__kbd">
              <kbd>⌘K</kbd>
            </span>
          </button>

          <div className="topbar__actions">
            <span className="sync-state" title="Latest captured command timestamp">
              <span className="status-dot" />
              <span>{latestEventTime}</span>
            </span>

            {dataset.source === "local-api" && (
              <button
                type="button"
                className="quiet-button"
                disabled={refreshing}
                onClick={() =>
                  void loadLocalStream(dataset.sourceLabel.includes("fixture") ? "fixture" : "agent_output")
                }
                aria-label="Refresh telemetry stream"
              >
                <RefreshCw size={15} aria-hidden="true" className={refreshing ? "animate-spin" : ""} />
                <span>{refreshing ? "Syncing…" : "Refresh"}</span>
              </button>
            )}

            <button
              type="button"
              className="quiet-button"
              onClick={() => setImportOpen(true)}
            >
              <Upload size={15} aria-hidden="true" />
              <span>Source</span>
            </button>

            <button
              type="button"
              className={`quiet-button ${exported ? "is-copied" : ""}`}
              onClick={exportSnapshot}
              aria-label="Export telemetry JSON"
            >
              {exported ? <Check size={15} aria-hidden="true" /> : <Download size={15} aria-hidden="true" />}
              <span>{exported ? "Exported" : "Export"}</span>
            </button>
          </div>
        </header>

        <main className="content-wrap">
          {activeSection === "overview" && (
            <OverviewView
              dataset={dataset}
              onInspectEvent={setInspectedEvent}
              onOpenSession={openSession}
              onNavigate={navigateTo}
            />
          )}

          {activeSection === "sessions" && (
            <SessionsView
              sessions={dataset.sessions}
              selectedSessionId={selectedSessionId}
              onSelectSession={setSelectedSessionId}
              onInspectEvent={setInspectedEvent}
            />
          )}

          {activeSection === "detections" && (
            <DetectionsView
              events={dataset.events}
              detections={dataset.detections}
              onInspectEvent={setInspectedEvent}
              onOpenSession={openSession}
            />
          )}

          {activeSection === "evidence" && (
            <EvidenceView
              events={dataset.events}
              authEvents={dataset.authEvents}
              networkAttempts={dataset.networkAttempts}
              onInspectEvent={setInspectedEvent}
            />
          )}

          {activeSection === "containment" && (
            <ContainmentView storageStatus={dataset.storageStatus} sourceLabel={dataset.sourceLabel} />
          )}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        sessions={dataset.sessions}
        events={dataset.events}
        onNavigate={navigateTo}
        onSelectSession={openSession}
        onInspectEvent={setInspectedEvent}
      />

      <EventInspector
        event={inspectedEvent}
        onClose={() => setInspectedEvent(null)}
        onOpenSession={openSession}
      />

      <TelemetryImportDialog
        open={importOpen}
        currentSourceLabel={dataset.sourceLabel}
        onClose={() => setImportOpen(false)}
        onLoadDataset={next => {
          setDataset(next);
          setSelectedSessionId(next.sessions[0]?.session_id ?? null);
          setInspectedEvent(null);
        }}
        onResetSample={() => {
          const empty = createEmptyDataset();
          setDataset(empty);
          setSelectedSessionId(null);
          setInspectedEvent(null);
          void loadLocalStream("agent_output", false);
        }}
      />
    </div>
  );
}

export default App;
