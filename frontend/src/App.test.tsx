import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { App } from "./App";
import { ContainmentView } from "./components/ContainmentView";
import { DetectionsView } from "./components/DetectionsView";
import { EventInspector } from "./components/EventInspector";
import { EvidenceView } from "./components/EvidenceView";
import { OverviewView } from "./components/OverviewView";
import { SessionsView } from "./components/SessionsView";
import { parseTelemetryBundle } from "./data/sampleTelemetry";

const FIXTURE_DIR = path.resolve(import.meta.dir, "../../fixtures/analyst_sample");

function readFixture(name: string): string {
  return readFileSync(path.join(FIXTURE_DIR, name), "utf8");
}

describe("BlackSpider dashboard UI rendering", () => {
  test("renders App shell in live-idle mode and all views with real correlated fixture telemetry", () => {
    const appHtml = renderToStaticMarkup(<App />);
    expect(appHtml).toContain("BLACKSPIDER");
    expect(appHtml).toContain("Waiting for telemetry");
    expect(appHtml).toContain("01 · Capture");

    const ds = parseTelemetryBundle({
      authEventsText: readFixture("auth_events.jsonl"),
      commandTelemetryText: readFixture("command_telemetry.jsonl"),
      cleanEventsText: readFixture("clean_events.jsonl"),
      cleanSyscallsJsonlText: readFixture("clean_syscalls.jsonl"),
      networkAttemptsText: readFixture("network_attempts.jsonl"),
      detectionsText: readFixture("detections.jsonl"),
      intentSummaryText: readFixture("intent_output_log.jsonl"),
      storageStatusText: JSON.stringify({
        limit_policy: "rotate_and_prune",
        any_limit_reached: false,
        any_writes_halted: false,
        agent_output: { total_bytes: 12800, budget_bytes: 268435456, usage_pct: 0.01 },
      }),
    });

    const overviewHtml = renderToStaticMarkup(
      <OverviewView
        dataset={ds}
        onInspectEvent={() => {}}
        onOpenSession={() => {}}
        onNavigate={() => {}}
      />
    );
    expect(overviewHtml).toContain("Sensor isolation active");
    expect(overviewHtml).toContain("CAPTURED COMMANDS");
    expect(overviewHtml).toContain("whoami; id");

    const sessionsHtml = renderToStaticMarkup(
      <SessionsView
        sessions={ds.sessions}
        selectedSessionId={ds.sessions[0]?.session_id ?? null}
        onSelectSession={() => {}}
        onInspectEvent={() => {}}
      />
    );
    expect(sessionsHtml).toContain("SSH session progression");
    expect(sessionsHtml).toContain("Observed progression:");

    const detectionsHtml = renderToStaticMarkup(
      <DetectionsView
        events={ds.events}
        detections={ds.detections}
        onInspectEvent={() => {}}
        onOpenSession={() => {}}
      />
    );
    expect(detectionsHtml).toContain("Behavioral rules &amp; MITRE ATT&amp;CK intent");
    expect(detectionsHtml).toContain("12-Tactic ATT&amp;CK coverage");
    expect(detectionsHtml).toContain("Matched ATT&amp;CK Linux techniques");

    const evidenceHtml = renderToStaticMarkup(
      <EvidenceView
        events={ds.events}
        authEvents={ds.authEvents}
        networkAttempts={ds.networkAttempts}
        onInspectEvent={() => {}}
      />
    );
    expect(evidenceHtml).toContain("Forensic evidence &amp; cleaner artifacts");
    expect(evidenceHtml).toContain("Cleaned shell commands with Base64/Hex decoding");

    const containmentHtml = renderToStaticMarkup(
      <ContainmentView storageStatus={ds.storageStatus} sourceLabel={ds.sourceLabel} />
    );
    expect(containmentHtml).toContain("Containment &amp; sandbox posture");
    expect(containmentHtml).toContain("Research VM · docker-compose.yml");
    expect(containmentHtml).toContain("Storage &amp; retention posture");
    expect(containmentHtml).toContain("rotate_and_prune");

    const inspectorHtml = renderToStaticMarkup(
      <EventInspector event={ds.events[0] ?? null} onClose={() => {}} onOpenSession={() => {}} />
    );
    expect(inspectorHtml).toContain("Command forensic record");
    expect(inspectorHtml).toContain("Intent classification distribution");
  });
});
