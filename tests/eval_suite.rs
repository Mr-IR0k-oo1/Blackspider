//! Reproducible offline integration evaluation suite for BlackSpider.
//!
//! Runs with harmless fixtures and local temp directories only:
//! - Requires zero private ML assets by default (`cargo test --locked --test eval_suite`).
//! - Never connects to external hosts or ships live exploit payloads.
//! - Keeps optional private ML asset checks behind `#[ignore]`.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use blackspider::auth::{
    AUTH_SCHEMA_VERSION, AuthCorrelator, AuthEvent, AuthResult, parse_auth_event_line,
    parse_sshd_syslog_with_ts,
};
use blackspider::cleaner::{
    CommandCorrelator, NETWORK_SCHEMA_VERSION, NetworkOutcome, NetworkSource,
    TraceNetworkCorrelator, clean_event, parse_firewall_log_line, parse_trace_envelope,
};
use blackspider::config::{DEFAULT_LOG_DIR, LimitPolicy, RetentionConfig};
use blackspider::detect::{
    AttributionSpecificity, BehavioralDetector, ObservationBatch, built_in_scenarios,
    evaluate_scenarios,
};
use blackspider::events::{
    CleanCommand, EVENT_SCHEMA_VERSION, Event, EventKind, TRACE_SCHEMA_VERSION, TraceEnvelope,
    TraceStatus,
};
use blackspider::integrity::{IntegrityLedger, ManifestKind, verify_manifest};
use blackspider::mitre::MitreData;
use blackspider::shell::{Identity, RunOutcome, Runner, Shell};
use blackspider::storage::{atomic_write, enforce_retention, rotate_file};
use blackspider::tail::Tailer;

const DEFAULT_COMPOSE: &str = include_str!("../docker-compose.yml");
const RESEARCH_COMPOSE: &str = include_str!("../docker-compose.research.yml");
const HONEYPOT_DOCKERFILE: &str = include_str!("../honeypot/Dockerfile");
const AGENT_DOCKERFILE: &str = include_str!("../Dockerfile");
const EGRESS_FIREWALL: &str = include_str!("../deploy/egress-firewall.sh");

struct CannedRunner {
    trace_lines: Vec<String>,
    exit_code: Option<i32>,
    status: TraceStatus,
}

impl Runner for CannedRunner {
    fn run(&mut self, _command_id: &str, _cmd: &str, _cwd: &Path) -> RunOutcome {
        let joined = self.trace_lines.join("\n");
        let bytes = joined.into_bytes();
        let len = bytes.len() as u64;
        RunOutcome {
            exit_code: self.exit_code,
            signal: None,
            exec_error: None,
            duration_ms: 8,
            trace_status: self.status,
            trace_bytes: len,
            trace_truncated: false,
            trace_error: None,
            trace_data: bytes,
        }
    }
}

#[test]
fn eval_docker_hardening_and_localhost_default_binding() {
    // Default compose profile binds SSH solely to loopback and blocks container/host escape paths.
    assert!(DEFAULT_COMPOSE.contains("\"127.0.0.1:2222:22\""));
    assert!(!DEFAULT_COMPOSE.contains("0.0.0.0"));
    assert!(RESEARCH_COMPOSE.contains("${BLACKSPIDER_RESEARCH_BIND_IP:-0.0.0.0}:2222:22"));

    for (name, compose) in [
        ("docker-compose.yml", DEFAULT_COMPOSE),
        ("docker-compose.research.yml", RESEARCH_COMPOSE),
    ] {
        assert!(!compose.contains("privileged: true"), "{name} must never enable privileged mode");
        assert!(!compose.contains("docker.sock"), "{name} must never mount Docker socket");
        assert!(!compose.contains("network_mode: host"), "{name} must never use host networking");
        for control in [
            "cap_drop:",
            "- ALL",
            "no-new-privileges:true",
            "read_only: true",
            "pids_limit:",
            "mem_limit:",
            "memswap_limit:",
            "network_mode: none",
            "enable_ipv6: false",
            "com.docker.network.bridge.enable_icc: \"false\"",
            "com.docker.network.bridge.enable_ip_masquerade: \"false\"",
            "192.0.2.53",
            &format!("honeypot_logs:{DEFAULT_LOG_DIR}"),
            &format!("honeypot_logs:{DEFAULT_LOG_DIR}:ro"),
        ] {
            assert!(compose.contains(control), "{name} missing hardening control `{control}`");
        }
    }

    assert!(HONEYPOT_DOCKERFILE.contains("PubkeyAuthentication no"));
    assert!(HONEYPOT_DOCKERFILE.contains("AllowTcpForwarding no"));
    assert!(HONEYPOT_DOCKERFILE.contains("PermitRootLogin no"));
    assert!(HONEYPOT_DOCKERFILE.contains("chmod 0640 /var/log/sysstat/auth.jsonl"));
    assert!(AGENT_DOCKERFILE.contains("USER agent"));
}

#[test]
fn eval_denied_outbound_network_and_dns_telemetry() {
    // 1. Validate firewall script enforces default-deny drop + kernel telemetry + emergency stop.
    for required in [
        "BLACKSPIDER_EGRESS_DROP:",
        "BLACKSPIDER_DNS_SINK_DROP:",
        "--sport 22 -m conntrack --ctstate ESTABLISHED",
        "ip route replace blackhole",
        "emergency-stop)",
        "verify)",
    ] {
        assert!(EGRESS_FIREWALL.contains(required), "egress-firewall.sh missing `{required}`");
    }

    // 2. Validate TraceNetworkCorrelator across DNS sendmmsg timeout, denied TCP connect, and denied SOCK_RAW.
    let mut corr = TraceNetworkCorrelator::default();
    let env = TraceEnvelope {
        schema_version: TRACE_SCHEMA_VERSION,
        ts: "2026-12-04T09:00:05.000000Z".into(),
        session_id: "sess-eval-net".into(),
        command_id: "sess-eval-net-c0001".into(),
        chunk_index: 0,
        is_final: true,
        trace_status: TraceStatus::Captured,
        trace_bytes: 512,
        trace_truncated: false,
        lines: vec![
            r#"100 1764838800.100000 execve("/bin/bash", ["/bin/bash", "-c", "curl https://sink.example/pkg"], 0x0) = 0"#.into(),
            r#"101 1764838800.110000 execve("/usr/bin/curl", ["curl", "https://sink.example/pkg"], 0x0) = 0"#.into(),
            r#"101 1764838800.120000 socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_UDP) = 3"#.into(),
            r#"101 1764838800.121000 connect(3, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.11")}, 16) = 0"#.into(),
            r#"101 1764838800.122000 sendmmsg(3, [{msg_hdr={msg_name=NULL, msg_namelen=0, msg_iov=[{iov_base="\x11\x22\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04sink\x07example\x00\x00\x01\x00\x01", iov_len=30}], msg_iovlen=1}}], 1, MSG_NOSIGNAL) = 1"#.into(),
            r#"101 1764838801.122000 poll([{fd=3, events=POLLIN}], 1, 1000) = 0 (Timeout)"#.into(),
            r#"102 1764838802.000000 socket(AF_PACKET, SOCK_RAW, htons(3)) = -1 EPERM (Operation not permitted)"#.into(),
            r#"103 1764838802.100000 socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) = 4"#.into(),
            r#"103 1764838802.101000 sendto(4, "\x00\x01", 2, 0, {sa_family=AF_INET, sin_port=htons(51820), sin_addr=inet_addr("203.0.113.20")}, 16) = 2"#.into(),
        ],
    };

    let attempts = corr.on_trace_envelope(&env);
    assert_eq!(attempts.len(), 3);
    assert_eq!(attempts[0].schema_version, NETWORK_SCHEMA_VERSION);
    assert_eq!(attempts[0].protocol, "dns");
    assert_eq!(attempts[0].dns_query.as_deref(), Some("sink.example"));
    assert_eq!(attempts[0].outcome, NetworkOutcome::TimedOut);
    assert_eq!(attempts[0].process.as_deref(), Some("curl"));

    assert_eq!(attempts[1].protocol, "raw");
    assert_eq!(attempts[1].outcome, NetworkOutcome::Denied);

    // Fire-and-forget external UDP without recv/poll remains Unconfirmed (never PolicyAllowed).
    assert_eq!(attempts[2].protocol, "udp");
    assert_eq!(attempts[2].outcome, NetworkOutcome::Unconfirmed);

    // 3. Validate host firewall kernel log drop ingestion.
    let fw = parse_firewall_log_line(
        "2026-12-04T09:00:10Z vm kernel: BLACKSPIDER_EGRESS_DROP: IN=br-honeynet OUT=eth0 SRC=172.30.99.2 DST=198.51.100.33 PROTO=TCP SPT=51200 DPT=443 SYN",
    )
    .unwrap();
    assert_eq!(fw.source, NetworkSource::HostFirewall);
    assert_eq!(fw.outcome, NetworkOutcome::Denied);
    assert_eq!(fw.dst_port, Some(443));
}

#[test]
fn eval_auth_capture_and_session_correlation() {
    let mut corr = AuthCorrelator::default();

    // Never log plaintext passwords; handle failed, invalid-user, preauth disconnect, and accepted login.
    let f1 = parse_sshd_syslog_with_ts(
        "<38>Dec  4 09:00:01 web sshd[71]: Failed password for invalid user oracle from 198.51.100.40 port 44100 ssh2",
        "2026-12-04T09:00:01Z".into(),
        "a-1".into(),
    )
    .unwrap();
    assert_eq!(f1.schema_version, AUTH_SCHEMA_VERSION);
    assert_eq!(f1.auth_result, AuthResult::Failed);
    assert_eq!(f1.invalid_user, Some(true));
    assert!(!serde_json::to_string(&f1).unwrap().contains("oraclepass"));

    let ok = parse_sshd_syslog_with_ts(
        "<38>Dec  4 09:00:05 web sshd[72]: Accepted password for deploy from 198.51.100.40 port 44101 ssh2",
        "2026-12-04T09:00:05Z".into(),
        "a-2".into(),
    )
    .unwrap();

    // Order-independent correlation: SessionStart arrives before or after auth event.
    let start_ev = Event {
        schema_version: EVENT_SCHEMA_VERSION,
        ts: "2026-12-04T09:00:05.100000Z".into(),
        session: "sess-auth-1".into(),
        src_ip: Some("198.51.100.40".into()),
        src_port: Some(44101),
        kind: EventKind::SessionStart {
            user: "deploy".into(),
            mode: blackspider::events::SessionMode::Interactive,
        },
    };
    assert!(corr.on_shell_event(&start_ev).is_none());
    let correlated = corr.correlate_auth(ok);
    assert_eq!(correlated.session_id.as_deref(), Some("sess-auth-1"));

    let end_ev = Event {
        schema_version: EVENT_SCHEMA_VERSION,
        ts: "2026-12-04T09:00:25.100000Z".into(),
        session: "sess-auth-1".into(),
        src_ip: Some("198.51.100.40".into()),
        src_port: Some(44101),
        kind: EventKind::SessionEnd { commands: 2 },
    };
    let end_auth = corr.on_shell_event(&end_ev).unwrap();
    assert_eq!(end_auth.auth_result, AuthResult::SessionEnd);
    assert_eq!(end_auth.session_id.as_deref(), Some("sess-auth-1"));
    assert_eq!(end_auth.commands, Some(2));
}

#[test]
fn eval_command_process_syscall_and_interleaved_correlation() {
    let dir = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(dir.path()).unwrap();
    let events_path = dir.path().join("events.jsonl");
    let syscalls_path = dir.path().join("syscalls.jsonl");

    let mut sh1 = Shell::new(
        events_path.clone(),
        syscalls_path.clone(),
        Identity { user: "deploy".into(), host: "web-prod-01".into(), home: home.clone() },
        "203.0.113.10 51001 172.30.99.2 22",
        home.clone(),
    );
    let mut sh2 = Shell::new(
        events_path.clone(),
        syscalls_path.clone(),
        Identity { user: "deploy".into(), host: "web-prod-01".into(), home: home.clone() },
        "203.0.113.11 51002 172.30.99.2 22",
        home,
    );

    let mut r1 = CannedRunner {
        trace_lines: vec![
            r#"10 1764838900.100000 execve("/bin/bash", ["/bin/bash", "-c", "dW5hbWU="], 0x0) = 0"#.into(),
            r#"11 1764838900.110000 execve("/usr/bin/uname", ["uname"], 0x0) = 0"#.into(),
        ],
        exit_code: Some(0),
        status: TraceStatus::Captured,
    };
    let mut r2 = CannedRunner {
        trace_lines: vec![
            r#"20 1764838901.100000 execve("/bin/bash", ["/bin/bash", "-c", "ps aux"], 0x0) = 0"#.into(),
        ],
        exit_code: Some(0),
        status: TraceStatus::Captured,
    };

    // Execute real/encoded command in session 1 and persona-simulated command in session 2 interleaved.
    let mut out1 = Vec::new();
    let mut out2 = Vec::new();
    sh1.start(blackspider::events::SessionMode::Interactive).unwrap();
    sh2.start(blackspider::events::SessionMode::Interactive).unwrap();
    sh1.execute("dW5hbWU=", &mut r1, &mut out1).unwrap();
    sh2.execute("ps aux", &mut r2, &mut out2).unwrap(); // simulated_persona; does NOT invoke r2
    sh2.execute("echo ok", &mut r2, &mut out2).unwrap();
    sh1.end().unwrap();
    sh2.end().unwrap();

    // Parse written telemetry streams via CommandCorrelator and verify zero cross-session mixing.
    let ev_raw = fs::read_to_string(&events_path).unwrap();
    let sc_raw = fs::read_to_string(&syscalls_path).unwrap();
    let mut cmd_corr = CommandCorrelator::default();
    let mut lifecycles = Vec::new();
    let mut cleaned = Vec::new();
    for line in ev_raw.lines() {
        let ev: Event = serde_json::from_str(line).unwrap();
        if let Some(lc) = cmd_corr.on_event(&ev) {
            lifecycles.push(lc);
        }
        if let Some(cc) = clean_event(line) {
            cleaned.push(cc);
        }
    }
    let traces: Vec<TraceEnvelope> = sc_raw
        .lines()
        .map(|l| parse_trace_envelope(l).unwrap())
        .collect();

    assert_eq!(cleaned.len(), 3);
    assert_eq!(cleaned[0].cmd, "uname");
    assert_eq!(cleaned[0].raw.as_deref(), Some("dW5hbWU="));
    assert_eq!(lifecycles.len(), 3);
    assert_eq!(lifecycles[1].trace_status, TraceStatus::SimulatedPersona);
    assert_eq!(traces.len(), 2, "only non-simulated commands write syscall TraceEnvelopes");
    assert_ne!(traces[0].command_id, traces[1].command_id);
    assert_eq!(traces[0].session_id, sh1.session_id());
    assert_eq!(traces[1].session_id, sh2.session_id());
}

#[test]
fn eval_malformed_and_partial_log_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("events.jsonl");
    let state_path = dir.path().join("events.offset");

    // 1. Migrate legacy bare-integer offset file.
    fs::write(&state_path, "0").unwrap();
    let mut f = File::create(&log_path).unwrap();
    writeln!(f, "corrupt-json-line").unwrap();
    write!(f, "{{\"schema_version\":1,\"ts\":\"2026-12-04T09:10:00Z\",\"session\":\"s-rec\",").unwrap();
    f.flush().unwrap();

    let mut t = Tailer::with_state(&log_path, &state_path).unwrap();
    let lines1 = t.read_new_lines().unwrap();
    // Only the complete trailing newline line is yielded; incomplete line stays buffered.
    assert_eq!(lines1, vec!["corrupt-json-line"]);
    assert!(clean_event(&lines1[0]).is_none());
    t.commit().unwrap();

    // Finish the partial line cleanly on next poll.
    let mut app = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
    writeln!(app, "\"event\":\"command\",\"command_id\":\"s-rec-c1\",\"cmd\":\"id\",\"cwd\":\"/\"}}").unwrap();
    app.flush().unwrap();

    let lines2 = t.read_new_lines().unwrap();
    assert_eq!(lines2.len(), 1);
    let parsed = clean_event(&lines2[0]).unwrap();
    assert_eq!(parsed.cmd, "id");
    assert_eq!(parsed.command_id.as_deref(), Some("s-rec-c1"));
    t.commit().unwrap();

    // Simulate in-place truncation -> Tailer rewinds and surfaces truncation event cleanly.
    fs::write(&log_path, "{\"schema_version\":1,\"ts\":\"2026-12-04T09:10:05Z\",\"session\":\"s-rec\",\"event\":\"command\",\"cmd\":\"uname\",\"cwd\":\"/\"}\n").unwrap();
    let lines3 = t.read_new_lines().unwrap();
    assert!(t.take_truncation_event().is_some());
    assert_eq!(clean_event(&lines3[0]).unwrap().cmd, "uname");

    // Corrupt syslog & trace lines remain non-fatal.
    assert!(parse_auth_event_line("not json").is_none());
    assert!(parse_trace_envelope("{bad json").is_none());
}

#[test]
fn eval_log_rotation_retention_integrity_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let raw_dir = dir.path().join("raw");
    let out_dir = dir.path().join("out");
    let state_dir = out_dir.join(".state");
    fs::create_dir_all(&raw_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let key = b"eval-hmac-secret-key-0123456789".to_vec();
    let events_log = raw_dir.join("events.jsonl");
    let batch1 = b"{\"schema_version\":1,\"ts\":\"2026-12-04T09:20:00Z\",\"session\":\"s1\",\"event\":\"command\",\"cmd\":\"id\",\"cwd\":\"/\"}\n";
    let batch2 = b"{\"schema_version\":1,\"ts\":\"2026-12-04T09:20:01Z\",\"session\":\"s1\",\"event\":\"command\",\"cmd\":\"whoami\",\"cwd\":\"/\"}\n";
    let batch3 = b"{\"schema_version\":1,\"ts\":\"2026-12-04T09:20:05Z\",\"session\":\"s1\",\"event\":\"command\",\"cmd\":\"pwd\",\"cwd\":\"/home/deploy\"}\n";
    fs::write(&events_log, batch1).unwrap();

    let mut t = Tailer::with_state(&events_log, state_dir.join("events.offset")).unwrap();
    let first = t.read_new_lines().unwrap();
    assert_eq!(first.len(), 1);
    t.commit().unwrap();

    // Rotate active log after more bytes arrive, before restarted tailer reads batch2.
    fs::OpenOptions::new().append(true).open(&events_log).unwrap().write_all(batch2).unwrap();
    let rotated = rotate_file(&events_log, None, None, None).unwrap().unwrap();
    assert!(rotated.exists());
    fs::write(&events_log, batch3).unwrap();

    // Simulate agent restart: drains remaining tail from rotated archive first, then new active file.
    let mut t_restarted = Tailer::with_state(&events_log, state_dir.join("events.offset")).unwrap();
    let drained = t_restarted.read_new_lines().unwrap();
    assert_eq!(drained.len(), 2);
    assert!(drained[0].contains("whoami") && drained[1].contains("pwd"));
    t_restarted.commit().unwrap();

    // Test integrity sealing, rotation ledger recovery, and tamper detection.
    let out_file = out_dir.join("clean_commands.log");
    let manifest_path = out_dir.join("integrity_manifest.jsonl");
    let integrity_state = state_dir.join("integrity.json");
    let mut ledger = IntegrityLedger::open(&manifest_path, &integrity_state, Some(key.clone())).unwrap();

    let payload = b"id\nwhoami\n";
    fs::write(&out_file, payload).unwrap();
    ledger.record_batch("clean_commands.log", "clean_commands.log", 0, payload, 2).unwrap();
    ledger
        .record_lifecycle_event(ManifestKind::Rotation, "raw:events.jsonl", "events.rot", "rotated")
        .unwrap();

    // Verify clean integrity, then corrupt state to prove crash recovery from manifest.
    atomic_write(&integrity_state, b"corrupt-state").unwrap();
    let reopened = IntegrityLedger::open(&manifest_path, &integrity_state, Some(key.clone())).unwrap();
    assert_eq!(reopened.next_seq(), 2);
    verify_manifest(&out_dir, &manifest_path, Some(&key)).unwrap();

    // 1-byte tamper must fail verification visibly.
    fs::write(&out_file, b"id\nwh0ami\n").unwrap();
    assert!(verify_manifest(&out_dir, &manifest_path, Some(&key)).is_err());

    // Retention enforcement respects file budget cleanly.
    let policy = RetentionConfig {
        max_file_bytes: 1024,
        max_rotated_files: 1,
        max_age_secs: 3600,
        raw_max_total_bytes: 4096,
        output_max_total_bytes: 4096,
        limit_policy: LimitPolicy::HaltWrites,
    };
    fs::write(out_dir.join("big.dat"), vec![b'a'; 5000]).unwrap();
    let outcome = enforce_retention(&out_dir, &[out_file.as_path()], &policy, 4096, None, None, None).unwrap();
    assert!(outcome.report.writes_halted);
}

#[test]
fn eval_detection_rules_pinned_attack_and_traceability() {
    let mitre = MitreData::pinned().unwrap();
    assert!(mitre.has_tactic("TA0006"));
    assert!(mitre.has_technique("T1059.004"));

    // Built-in 10-scenario suite covers all 9 attack domains with zero FPs / FNs.
    let metrics = evaluate_scenarios(&built_in_scenarios()).unwrap();
    assert_eq!(metrics.false_positives, 0);
    assert_eq!(metrics.false_negatives, 0);
    assert_eq!(metrics.precision, 1.0);
    assert_eq!(metrics.recall, 1.0);

    // Conservative attribution check: unknown binary outbound connect must NOT invent T1105/T1095.
    let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
    let ambig = detector.evaluate_batch(&ObservationBatch {
        auth_events: &[],
        commands: &[CleanCommand {
            ts: "2026-12-04T09:30:00Z".into(),
            session: "s-amb".into(),
            command_id: Some("s-amb-1".into()),
            src_ip: Some("203.0.113.55".into()),
            cwd: Some("/tmp".into()),
            cmd: "/home/deploy/worker".into(),
            raw: None,
        }],
        lifecycles: &[],
        traces: &[],
        network_attempts: &[blackspider::cleaner::NetworkAttempt {
            schema_version: NETWORK_SCHEMA_VERSION,
            ts: "2026-12-04T09:30:01Z".into(),
            source: NetworkSource::SyscallTrace,
            session_id: Some("s-amb".into()),
            command_id: Some("s-amb-1".into()),
            pid: Some(42),
            process: Some("worker".into()),
            exe: Some("/home/deploy/worker".into()),
            syscall: "connect".into(),
            family: "AF_INET".into(),
            protocol: "tcp".into(),
            dst_host: None,
            dst_ip: "198.51.100.200".into(),
            dst_port: Some(4444),
            dns_query: None,
            dns_qtype: None,
            outcome: NetworkOutcome::TimedOut,
            result: Some("-1 ETIMEDOUT".into()),
            raw: "connect".into(),
        }],
    });
    assert_eq!(ambig.len(), 1);
    assert_eq!(ambig[0].attribution_specificity, AttributionSpecificity::TacticOnly);
    assert!(ambig[0].technique_ids.is_empty());
}

#[test]
fn eval_benign_admin_false_positives() {
    let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
    let admin_auth = vec![
        AuthEvent {
            schema_version: AUTH_SCHEMA_VERSION,
            ts: "2026-12-04T09:40:00Z".into(),
            event_id: "adm-a1".into(),
            src_ip: Some("198.51.100.5".into()),
            src_port: Some(50001),
            username: Some("deploy".into()),
            auth_result: AuthResult::Failed,
            auth_method: Some("password".into()),
            session_id: None,
            auth_event_id: None,
            sshd_pid: Some(90),
            invalid_user: Some(false),
            preauth: Some(false),
            reason: None,
            commands: None,
            duration_ms: None,
        },
        AuthEvent {
            schema_version: AUTH_SCHEMA_VERSION,
            ts: "2026-12-04T09:40:04Z".into(),
            event_id: "adm-a2".into(),
            src_ip: Some("198.51.100.5".into()),
            src_port: Some(50002),
            username: Some("deploy".into()),
            auth_result: AuthResult::Success,
            auth_method: Some("password".into()),
            session_id: Some("s-adm".into()),
            auth_event_id: None,
            sshd_pid: Some(91),
            invalid_user: Some(false),
            preauth: Some(false),
            reason: None,
            commands: None,
            duration_ms: None,
        },
    ];
    let admin_cmds = vec![
        ("s-adm-c1", "ls -la /var/www/northstar-web"),
        ("s-adm-c2", "uname -a"),
        ("s-adm-c3", "crontab -l"),
        ("s-adm-c4", "cat /home/deploy/.env.example"),
        ("s-adm-c5", "systemctl status northstar-api"),
        ("s-adm-c6", "curl -I http://127.0.0.1:8000/healthz"),
        ("s-adm-c7", "tail -n 20 /var/log/nginx/access.log"),
    ]
    .into_iter()
    .map(|(cid, cmd)| CleanCommand {
        ts: "2026-12-04T09:40:10Z".into(),
        session: "s-adm".into(),
        command_id: Some(cid.into()),
        src_ip: Some("198.51.100.5".into()),
        cwd: Some("/home/deploy".into()),
        cmd: cmd.into(),
        raw: None,
    })
    .collect::<Vec<_>>();

    let dets = detector.evaluate_batch(&ObservationBatch {
        auth_events: &admin_auth,
        commands: &admin_cmds,
        lifecycles: &[],
        traces: &[],
        network_attempts: &[],
    });
    assert!(
        dets.is_empty(),
        "benign single-domain ops/admin workflow must not emit detections: {dets:?}"
    );

    // Adding a second discovery domain (`ps aux`) stays strictly bounded to Low discovery
    // (`BS-DISC-001`) without falsely escalating to High/Medium C2, persistence, or cred rules.
    let multi_domain_dets = detector.evaluate_batch(&ObservationBatch {
        auth_events: &[],
        commands: &[CleanCommand {
            ts: "2026-12-04T09:40:30Z".into(),
            session: "s-adm".into(),
            command_id: Some("s-adm-c8".into()),
            src_ip: Some("198.51.100.5".into()),
            cwd: Some("/home/deploy".into()),
            cmd: "ps aux".into(),
            raw: None,
        }],
        lifecycles: &[],
        traces: &[],
        network_attempts: &[],
    });
    assert!(multi_domain_dets.iter().all(|d| d.rule_id == "BS-DISC-001" && d.severity == blackspider::detect::Severity::Low));
}

#[cfg(feature = "agent")]
#[test]
fn eval_analyst_api_access_control_and_export() {
    use blackspider::analyst::{
        ANALYST_API_SCHEMA_VERSION, AnalystConfig, AnalystExportBundle, AnalystFilter, HttpRequest,
        TelemetryDataset, route_request,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;

    let ds = TelemetryDataset::from_embedded_fixture().unwrap();
    let cfg = AnalystConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8787),
        allow_remote: false,
        token: "eval-suite-explicit-token-0123456789".into(),
        token_was_explicit: true,
        allow_raw_logs: false,
        raw_log_dir: None,
        output_dir: PathBuf::from("fixtures/analyst_sample"),
        use_fixture: true,
    };

    // Unauthenticated snapshot and raw logs are blocked.
    let unauth = route_request(
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/snapshot".into(),
            query: String::new(),
            auth_header: None,
        },
        &ds,
        &cfg,
    );
    assert_eq!(unauth.status, 401);

    let raw_denied = route_request(
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/raw/events".into(),
            query: String::new(),
            auth_header: Some(format!("Bearer {}", cfg.token)),
        },
        &ds,
        &cfg,
    );
    assert_eq!(raw_denied.status, 403);

    // Filtered JSON export resolves every detection supporting event ID.
    let exp = route_request(
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/export.json".into(),
            query: "min_severity=high".into(),
            auth_header: Some(format!("Bearer {}", cfg.token)),
        },
        &ds,
        &cfg,
    );
    assert_eq!(exp.status, 200);
    let bundle: AnalystExportBundle = serde_json::from_slice(&exp.body).unwrap();
    assert_eq!(bundle.export_schema_version, ANALYST_API_SCHEMA_VERSION);
    for det in &bundle.snapshot.detections {
        assert!(!det.resolved_evidence.is_empty());
        assert_eq!(det.supporting_event_ids.len(), det.resolved_evidence.len());
    }
    let _ = AnalystFilter::default();
}

#[cfg(feature = "agent")]
#[test]
#[ignore = "requires private ML assets in assets/ (models/minilm, trained_models/classifier.json, data/transition_matrix.json, data/enterprise-attack.json)"]
fn eval_private_ml_assets_intent_pipeline() {
    use blackspider::classifier::IntentClassifier;
    use blackspider::config::Paths;
    use blackspider::embedding::EmbeddingModel;
    use blackspider::intent::IntentService;
    use blackspider::transition::TransitionModel;

    let paths = Paths::from_env();
    let mitre = MitreData::load(&paths.mitre_bundle).expect("enterprise-attack.json missing");
    let embedder = EmbeddingModel::load(&paths.embedding_model_dir).expect("minilm model missing");
    let classifier = IntentClassifier::load(&paths.classifier).expect("classifier.json missing");
    let transitions = TransitionModel::load(&paths.transition_matrix).expect("transition_matrix.json missing");

    let mut service = IntentService::new(mitre, embedder, classifier, transitions);
    let analysis = service
        .analyze_command("s-ml-eval", "whoami")
        .unwrap();
    assert!(!analysis.predicted_tactic_id.is_empty());
    assert!(analysis.confidence.is_finite());
}
