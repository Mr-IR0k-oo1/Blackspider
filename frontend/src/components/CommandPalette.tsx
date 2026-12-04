import { Activity, CircleAlert, Command, Radar, Search, ShieldCheck, Terminal } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { CommandTelemetry, NavSection, SessionRecord } from "../types/telemetry";

interface PaletteItem {
  id: string;
  group: "Views" | "Sessions" | "Commands" | "Techniques";
  label: string;
  meta: string;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  sessions: SessionRecord[];
  events: CommandTelemetry[];
  onNavigate: (section: NavSection) => void;
  onSelectSession: (sessionId: string) => void;
  onInspectEvent: (event: CommandTelemetry) => void;
}

export function CommandPalette({
  open,
  onClose,
  sessions,
  events,
  onNavigate,
  onSelectSession,
  onInspectEvent,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIndex(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const allItems = useMemo<PaletteItem[]>(() => {
    const viewItems: PaletteItem[] = [
      { id: "v-overview", group: "Views", label: "Overview", meta: "Telemetry pulse & timeline", onSelect: () => onNavigate("overview") },
      { id: "v-sessions", group: "Views", label: "Sessions", meta: "Per-login SSH progression replay", onSelect: () => onNavigate("sessions") },
      { id: "v-detections", group: "Views", label: "Detections", meta: "MITRE ATT&CK tactics & transitions", onSelect: () => onNavigate("detections") },
      { id: "v-evidence", group: "Views", label: "Evidence", meta: "Decoded payloads, strace & JSONL", onSelect: () => onNavigate("evidence") },
      { id: "v-containment", group: "Views", label: "Containment", meta: "Sandbox & sshd hardening posture", onSelect: () => onNavigate("containment") },
    ];

    const sessionItems: PaletteItem[] = sessions.map(s => ({
      id: `s-${s.session_id}`,
      group: "Sessions",
      label: `${s.session_id} · ${s.src_ip}`,
      meta: `${s.commands.length} cmds · ${s.mode} · ${s.top_tactic_id}`,
      onSelect: () => {
        onSelectSession(s.session_id);
        onNavigate("sessions");
      },
    }));

    const eventItems: PaletteItem[] = events.map(ev => ({
      id: `e-${ev.id}`,
      group: "Commands",
      label: ev.cmd,
      meta: `${ev.src_ip} · ${ev.predicted_tactic_id} ${ev.predicted_tactic_name}`,
      onSelect: () => onInspectEvent(ev),
    }));

    const seenTech = new Set<string>();
    const techItems: PaletteItem[] = [];
    for (const ev of events) {
      for (const tech of ev.possible_techniques) {
        if (seenTech.has(tech.technique_id)) continue;
        seenTech.add(tech.technique_id);
        techItems.push({
          id: `t-${tech.technique_id}`,
          group: "Techniques",
          label: `${tech.technique_id} · ${tech.name}`,
          meta: ev.predicted_tactic_name,
          onSelect: () => onNavigate("detections"),
        });
      }
    }

    return [...viewItems, ...sessionItems, ...eventItems, ...techItems];
  }, [events, sessions, onInspectEvent, onNavigate, onSelectSession]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allItems.slice(0, 14);
    return allItems
      .filter(item => item.label.toLowerCase().includes(q) || item.meta.toLowerCase().includes(q) || item.group.toLowerCase().includes(q))
      .slice(0, 16);
  }, [allItems, query]);

  useEffect(() => {
    if (activeIndex >= filtered.length) setActiveIndex(0);
  }, [activeIndex, filtered.length]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex(prev => (filtered.length > 0 ? (prev + 1) % filtered.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex(prev => (filtered.length > 0 ? (prev - 1 + filtered.length) % filtered.length : 0));
      } else if (e.key === "Enter" && filtered[activeIndex]) {
        e.preventDefault();
        filtered[activeIndex].onSelect();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeIndex, filtered, onClose, open]);

  if (!open) return null;

  const grouped = filtered.reduce<Record<string, Array<{ item: PaletteItem; index: number }>>>((acc, item, index) => {
    if (!acc[item.group]) acc[item.group] = [];
    acc[item.group]!.push({ item, index });
    return acc;
  }, {});

  function groupIcon(group: PaletteItem["group"]) {
    if (group === "Views") return <Radar size={14} aria-hidden="true" />;
    if (group === "Sessions") return <Activity size={14} aria-hidden="true" />;
    if (group === "Commands") return <Terminal size={14} aria-hidden="true" />;
    return <CircleAlert size={14} aria-hidden="true" />;
  }

  return (
    <div className="cmdk-backdrop" role="presentation" onClick={onClose}>
      <div
        className="cmdk-panel"
        role="dialog"
        aria-modal="true"
        aria-label="Jump to session, command, or MITRE technique"
        onClick={e => e.stopPropagation()}
      >
        <div className="cmdk-field">
          <Search size={16} aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={e => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder="Search commands, source IPs, sessions, or TA/T IDs…"
            aria-label="Search telemetry"
          />
          <button type="button" className="cmdk-esc" onClick={onClose}>
            Esc
          </button>
        </div>

        <div className="cmdk-results" role="listbox" aria-label="Matching telemetry items">
          {filtered.length === 0 ? (
            <div className="cmdk-empty">
              <ShieldCheck size={18} aria-hidden="true" />
              <p>No matching sessions, commands, or techniques for “{query}”.</p>
            </div>
          ) : (
            Object.entries(grouped).map(([group, entries]) => (
              <div key={group} className="cmdk-group">
                <p className="cmdk-group__label">{group}</p>
                {entries.map(({ item, index }) => (
                  <button
                    key={item.id}
                    type="button"
                    role="option"
                    aria-selected={index === activeIndex}
                    className={`cmdk-item ${index === activeIndex ? "cmdk-item--active" : ""}`}
                    onMouseEnter={() => setActiveIndex(index)}
                    onClick={() => {
                      item.onSelect();
                      onClose();
                    }}
                  >
                    <span className="cmdk-item__icon">{groupIcon(item.group)}</span>
                    <span className="cmdk-item__label">{item.label}</span>
                    <span className="cmdk-item__meta">{item.meta}</span>
                  </button>
                ))}
              </div>
            ))
          )}
        </div>

        <div className="cmdk-foot">
          <span><kbd>↑</kbd><kbd>↓</kbd> Navigate</span>
          <span><kbd>↵</kbd> Inspect</span>
          <span><kbd>Esc</kbd> Close</span>
          <span className="cmdk-foot__count">{filtered.length} shown</span>
        </div>
      </div>
    </div>
  );
}
