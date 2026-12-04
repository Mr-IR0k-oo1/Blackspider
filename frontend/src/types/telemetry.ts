export type SessionMode = "interactive" | "exec";

export type RiskSeverity = "critical" | "high" | "medium" | "low";

export type NavSection = "overview" | "sessions" | "detections" | "evidence" | "containment";

export interface NextTactic {
  tactic_id: string;
  probability: number;
}

export interface TechniqueSummary {
  technique_id: string;
  name: string;
  description: string;
}

export interface SyscallLine {
  pid: number;
  syscall: string;
  args: string;
  result: string;
  category: "process" | "file" | "network" | "other";
}

export interface CommandTelemetry {
  id: string;
  session_id: string;
  command_ts: string;
  analyzed_at: string;
  src_ip: string;
  src_port?: number;
  user: string;
  mode: SessionMode;
  cwd: string;
  cmd: string;
  raw?: string;
  encoding?: "base64" | "hex";
  previous_tactic: string | null;
  predicted_tactic_id: string;
  predicted_tactic_name: string;
  confidence: number;
  severity: RiskSeverity;
  likely_next_tactics: NextTactic[];
  possible_techniques: TechniqueSummary[];
  session_progression: string[];
  all_tactic_probabilities: Record<string, number>;
  syscalls: SyscallLine[];
  raw_jsonl: string;
}

export interface SessionRecord {
  session_id: string;
  src_ip: string;
  src_port?: number;
  user: string;
  mode: SessionMode;
  started_at: string;
  ended_at?: string;
  active: boolean;
  commands: CommandTelemetry[];
  progression: string[];
  peak_severity: RiskSeverity;
  decoded_count: number;
  top_tactic_id: string;
  top_tactic_name: string;
}

export interface TelemetryDataset {
  source: "sample" | "local-api" | "uploaded";
  sourceLabel: string;
  loadedAt: string;
  hostLabel: string;
  events: CommandTelemetry[];
  sessions: SessionRecord[];
  rawSyscallsCount: number;
  notes: string[];
}

export interface ContainmentControl {
  id: string;
  layer: "honeypot" | "comm-agent" | "ssh-daemon" | "host-profile";
  control: string;
  enforcedValue: string;
  scope: string;
  status: "enforced" | "operator-managed";
  detail: string;
}
