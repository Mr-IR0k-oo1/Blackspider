export type SessionMode = "interactive" | "exec";

export type RiskSeverity = "critical" | "high" | "medium" | "low";

export type NavSection = "overview" | "sessions" | "detections" | "evidence" | "containment";

export type TraceStatus =
  | "captured"
  | "truncated"
  | "empty"
  | "untraced_builtin"
  | "simulated_persona"
  | "strace_unavailable"
  | "failed";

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
  lineNumber?: number;
}

export interface CommandTelemetry {
  id: string;
  command_id?: string;
  session_id: string;
  command_ts: string;
  end_ts?: string;
  duration_ms?: number;
  analyzed_at: string;
  src_ip: string;
  src_port?: number;
  user: string;
  mode: SessionMode;
  cwd: string;
  cmd: string;
  raw?: string;
  encoding?: "base64" | "hex";
  exit_code?: number | null;
  trace_status?: TraceStatus;
  trace_bytes?: number;
  trace_truncated?: boolean;
  trace_ref?: string;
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

export interface AuthEventRecord {
  schema_version: number;
  ts: string;
  event_id: string;
  src_ip?: string;
  src_port?: number;
  username?: string;
  auth_result: "failed" | "success" | "disconnected" | "session_end";
  auth_method?: string;
  session_id?: string;
  auth_event_id?: string;
  sshd_pid?: number;
  invalid_user?: boolean;
  preauth?: boolean;
  reason?: string;
  commands?: number;
  duration_ms?: number;
}

export interface NetworkAttemptRecord {
  schema_version: number;
  ts: string;
  source: "syscall_trace" | "host_firewall";
  session_id?: string;
  command_id?: string;
  pid?: number;
  process?: string;
  exe?: string;
  syscall: string;
  family: string;
  protocol: string;
  dst_host?: string;
  dst_ip: string;
  dst_port?: number;
  dns_query?: string;
  dns_qtype?: string;
  outcome: "denied" | "timed_out" | "policy_allowed" | "unconfirmed";
  result: string;
  raw?: string;
}

export interface DetectionEvidenceRef {
  source?: string;
  kind?: string;
  event_id: string;
  session_id?: string;
  command_id?: string;
  ts?: string;
  detail: string;
}

export interface DetectionRecord {
  schema_version: number;
  ts: string;
  detection_id: string;
  rule_id: string;
  rule_version: string;
  mitre_data_version: string;
  title: string;
  severity: RiskSeverity;
  confidence: number;
  confidence_tier: "tentative" | "moderate" | "high";
  confidence_rationale: string;
  supporting_event_ids: string[];
  evidence: DetectionEvidenceRef[];
  tactic_ids: string[];
  technique_ids: string[];
  attribution_specificity: "exact_technique" | "tactic_only";
  session_id?: string;
  campaign_key: string;
  src_ip?: string;
}

export interface StorageStatusSummary {
  limit_policy: string;
  any_limit_reached: boolean;
  any_writes_halted: boolean;
  agent_output?: {
    total_bytes: number;
    budget_bytes: number;
    usage_pct: number;
  };
  raw_honeypot?: {
    total_bytes: number;
    budget_bytes: number;
    usage_pct: number;
  };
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
  detection_count: number;
  network_attempt_count: number;
}

export interface TelemetryDataset {
  source: "live-idle" | "local-api" | "analyst-api" | "uploaded";
  sourceLabel: string;
  loadedAt: string;
  hostLabel: string;
  events: CommandTelemetry[];
  sessions: SessionRecord[];
  authEvents: AuthEventRecord[];
  networkAttempts: NetworkAttemptRecord[];
  detections: DetectionRecord[];
  storageStatus?: StorageStatusSummary;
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
