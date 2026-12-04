//! BlackSpider agent.
//!
//! ```text
//! blackspider [run]     cleaner + intent listener (default)
//! blackspider cleaner   honeypot events → clean datasets
//! blackspider intent    clean commands → intent JSONL
//! ```

use std::io::Write;
use std::path::Path;
use std::thread::{self, sleep};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use blackspider::auth::{AuthCorrelator, AuthEvent, AuthResult, parse_auth_event_line};
use blackspider::classifier::IntentClassifier;
use blackspider::cleaner::{
    CommandCorrelator, clean_event, extract_network_attempt_for_command, parse_trace_envelope,
};
use blackspider::config::Paths;
use blackspider::embedding::EmbeddingModel;
use blackspider::events::{CleanCommand, Event, EventKind};
use blackspider::intent::IntentService;
use blackspider::mitre::MitreData;
use blackspider::shell::open_append_no_symlink;
use blackspider::tail::Tailer;
use blackspider::transition::TransitionModel;
use indexmap::IndexMap;
use serde::Serialize;

const CLEANER_POLL: Duration = Duration::from_millis(500);
const INTENT_POLL: Duration = Duration::from_secs(1);

fn append(path: &Path, data: &[u8]) -> Result<()> {
    open_append_no_symlink(path)
        .and_then(|mut f| f.write_all(data))
        .with_context(|| format!("appending to {}", path.display()))
}

/// Appends one line per item; does nothing for an empty batch.
fn append_lines<I: IntoIterator<Item = String>>(path: &Path, lines: I) -> Result<()> {
    let mut buf = String::new();
    for line in lines {
        buf.push_str(&line);
        buf.push('\n');
    }
    if buf.is_empty() { Ok(()) } else { append(path, buf.as_bytes()) }
}

fn tailer(paths: &Paths, file: &Path, state_name: &str) -> Result<Tailer> {
    Tailer::with_state(file, paths.state_dir().join(state_name))
        .with_context(|| format!("loading tail state for {}", file.display()))
}

fn ingest_shell_events(
    lines: &[String],
    auth_corr: &mut AuthCorrelator,
    cmd_corr: &mut CommandCorrelator,
    parsed: &mut Vec<Event>,
    lifecycle_out: &mut Vec<String>,
) {
    let mut malformed = 0usize;
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Event>(line) {
            Ok(ev) => {
                if matches!(ev.kind, EventKind::SessionStart { .. }) {
                    auth_corr.on_shell_event(&ev);
                }
                if let Some(lifecycle) = cmd_corr.on_event(&ev)
                    && let Ok(json) = serde_json::to_string(&lifecycle)
                {
                    lifecycle_out.push(json);
                }
                parsed.push(ev);
            }
            Err(_) => malformed += 1,
        }
    }
    if malformed > 0 {
        eprintln!("[cleaner] skipped {malformed} malformed event line(s)");
    }
}

fn has_unmatched_auth(raw_auth: &[AuthEvent], correlator: &AuthCorrelator) -> bool {
    raw_auth.iter().any(|a| {
        a.auth_result == AuthResult::Success
            && a.src_ip
                .as_deref()
                .zip(a.src_port)
                .zip(a.username.as_deref())
                .is_some_and(|((ip, port), user)| !correlator.has_session_for(ip, port, user))
    })
}

fn clean_once(
    paths: &Paths,
    events: &mut Tailer,
    syscalls: &mut Tailer,
    auth: &mut Tailer,
    auth_corr: &mut AuthCorrelator,
    cmd_corr: &mut CommandCorrelator,
    wait_for_session: bool,
) -> Result<()> {
    let mut raw_events = events.read_new_lines()?;
    let raw_auth_lines = auth.read_new_lines()?;
    let mut malformed_auth = 0usize;
    let mut raw_auth: Vec<AuthEvent> = Vec::new();
    for line in &raw_auth_lines {
        if line.trim().is_empty() {
            continue;
        }
        match parse_auth_event_line(line) {
            Some(ev) => raw_auth.push(ev),
            None => malformed_auth += 1,
        }
    }
    if malformed_auth > 0 {
        eprintln!("[cleaner] skipped {malformed_auth} malformed auth line(s)");
    }

    let mut parsed_events = Vec::new();
    let mut lifecycle_out = Vec::new();
    ingest_shell_events(&raw_events, auth_corr, cmd_corr, &mut parsed_events, &mut lifecycle_out);

    if wait_for_session && has_unmatched_auth(&raw_auth, auth_corr) {
        for _ in 0..5 {
            sleep(Duration::from_millis(20));
            let extra = events.read_new_lines()?;
            if extra.is_empty() {
                continue;
            }
            ingest_shell_events(&extra, auth_corr, cmd_corr, &mut parsed_events, &mut lifecycle_out);
            raw_events.extend(extra);
            if !has_unmatched_auth(&raw_auth, auth_corr) {
                break;
            }
        }
    }

    let clean: Vec<CleanCommand> = raw_events.iter().filter_map(|l| clean_event(l)).collect();
    append_lines(&paths.clean_commands(), clean.iter().map(|c| c.cmd.clone()))?;
    append_lines(&paths.clean_events(), clean.iter().map(|c| serde_json::to_string(c).unwrap_or_default()))?;
    append_lines(&paths.command_telemetry(), lifecycle_out)?;

    let mut out_auth: Vec<String> = Vec::with_capacity(raw_auth.len());
    for a in raw_auth.drain(..) {
        let correlated = auth_corr.correlate_auth(a);
        if let Ok(line) = serde_json::to_string(&correlated) {
            out_auth.push(line);
        }
    }
    for ev in &parsed_events {
        if matches!(ev.kind, EventKind::SessionEnd { .. })
            && let Some(end_ev) = auth_corr.on_shell_event(ev)
            && let Ok(line) = serde_json::to_string(&end_ev)
        {
            out_auth.push(line);
        }
    }
    append_lines(&paths.auth_events(), out_auth)?;
    events.commit()?;
    auth.commit()?;

    let raw_traces = syscalls.read_new_lines()?;
    let mut clean_traces = Vec::new();
    let mut attempts = Vec::new();
    let mut malformed_traces = 0usize;
    for line in raw_traces {
        if line.trim().is_empty() {
            continue;
        }
        let Some(env) = parse_trace_envelope(&line) else {
            malformed_traces += 1;
            continue;
        };
        for call in &env.lines {
            if let Some(a) = extract_network_attempt_for_command(
                call,
                Some(&env.session_id),
                Some(&env.command_id),
            ) && let Ok(json) = serde_json::to_string(&a)
            {
                attempts.push(json);
            }
        }
        if let Ok(json) = serde_json::to_string(&env) {
            clean_traces.push(json);
        }
    }
    if malformed_traces > 0 {
        eprintln!("[cleaner] skipped {malformed_traces} malformed trace envelope line(s)");
    }
    append_lines(&paths.network_attempts(), attempts)?;
    append_lines(&paths.clean_syscalls(), clean_traces)?;
    syscalls.commit()?;
    Ok(())
}

fn run_cleaner(paths: &Paths) -> Result<()> {
    std::fs::create_dir_all(&paths.output_dir)
        .with_context(|| format!("creating {}", paths.output_dir.display()))?;
    let mut events = tailer(paths, &paths.honeypot_events, "events.offset")?;
    let mut syscalls = tailer(paths, &paths.honeypot_syscalls, "syscalls.offset")?;
    let mut auth = tailer(paths, &paths.honeypot_auth, "auth.offset")?;
    let mut auth_corr = AuthCorrelator::default();
    let mut cmd_corr = CommandCorrelator::default();

    println!("[+] Command Cleaner Running");
    loop {
        clean_once(
            paths,
            &mut events,
            &mut syscalls,
            &mut auth,
            &mut auth_corr,
            &mut cmd_corr,
            true,
        )?;
        sleep(CLEANER_POLL);
    }
}

#[derive(Serialize)]
struct SummaryEntry<'a, T: Serialize> {
    timestamp: &'a str,
    command_ts: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    command_id: Option<&'a str>,
    src_ip: Option<&'a str>,
    #[serde(flatten)]
    result: &'a T,
}

#[derive(Serialize)]
struct FullEntry<'a> {
    timestamp: &'a str,
    command_ts: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    command_id: Option<&'a str>,
    src_ip: Option<&'a str>,
    session_id: &'a str,
    input_command: &'a str,
    predicted_tactic_id: &'a str,
    confidence: f64,
    all_tactic_probabilities: &'a IndexMap<String, f64>,
}

fn run_intent(paths: &Paths) -> Result<()> {
    println!("Loading MITRE dataset...");
    let mitre = MitreData::load(&paths.mitre_bundle)?;
    println!("Total Tactics: {}", mitre.tactics.len());
    println!("Total Linux Techniques: {}", mitre.techniques.len());

    let embedder = EmbeddingModel::load(&paths.embedding_model_dir)?;
    let classifier = IntentClassifier::load(&paths.classifier)?;
    let transitions = TransitionModel::load(&paths.transition_matrix)?;
    let mut service = IntentService::new(mitre, embedder, classifier, transitions);

    let input = paths.clean_events();
    std::fs::create_dir_all(&paths.output_dir)?;
    append(&input, b"")?;

    println!("\nIntent AI File Listener Started");
    println!("Watching: {}", input.display());
    println!("{}", "-".repeat(50));

    let mut tail = tailer(paths, &input, "clean_events.offset")?;
    loop {
        for line in tail.read_new_lines()? {
            let Ok(cmd) = serde_json::from_str::<CleanCommand>(&line) else { continue };
            analyze(&mut service, paths, &cmd)?;
        }
        tail.commit()?;
        sleep(INTENT_POLL);
    }
}

fn analyze(service: &mut IntentService<EmbeddingModel>, paths: &Paths, cmd: &CleanCommand) -> Result<()> {
    // Naive UTC ISO-8601 with microseconds, e.g. 2026-11-28T10:15:02.418233.
    let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6f").to_string();
    let src_ip = cmd.src_ip.as_deref();

    let result = match service.analyze_command(&cmd.session, &cmd.cmd) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[{timestamp}] {} → analysis failed: {e:#}", cmd.cmd);
            return Ok(());
        }
    };

    println!(
        "[{timestamp}] {} {} → {} (conf={})",
        cmd.session, cmd.cmd, result.predicted_tactic_id, result.confidence
    );

    let command_id = cmd.command_id.as_deref();
    let summary = SummaryEntry { timestamp: &timestamp, command_ts: &cmd.ts, command_id, src_ip, result: &result };
    append_lines(&paths.intent_summary(), [serde_json::to_string(&summary)?])?;
    let full = FullEntry {
        timestamp: &timestamp,
        command_ts: &cmd.ts,
        command_id,
        src_ip,
        session_id: &cmd.session,
        input_command: &cmd.cmd,
        predicted_tactic_id: &result.predicted_tactic_id,
        confidence: result.confidence,
        all_tactic_probabilities: &result.all_tactic_probabilities,
    };
    append_lines(&paths.intent_full(), [serde_json::to_string(&full)?])
}

/// Runs both workers. If either stops, the process exits non-zero so the
/// container's restart policy brings the whole agent back.
fn run_all() -> Result<()> {
    let mut workers = vec![
        ("cleaner", thread::Builder::new().name("cleaner".into()).spawn(|| run_cleaner(&Paths::from_env()))?),
        ("intent", thread::Builder::new().name("intent".into()).spawn(|| run_intent(&Paths::from_env()))?),
    ];

    loop {
        if let Some(i) = workers.iter().position(|(_, h)| h.is_finished()) {
            let (name, handle) = workers.swap_remove(i);
            return match handle.join() {
                Ok(Ok(())) => bail!("{name} worker stopped"),
                Ok(Err(e)) => Err(e.context(format!("{name} worker failed"))),
                Err(_) => bail!("{name} worker panicked"),
            };
        }
        sleep(Duration::from_millis(500));
    }
}

fn main() -> Result<()> {
    let cmd = std::env::args().nth(1);
    match cmd.as_deref() {
        None | Some("run") => run_all(),
        Some("cleaner") => run_cleaner(&Paths::from_env()),
        Some("intent") => run_intent(&Paths::from_env()),
        Some(other) => bail!("unknown command {other:?}; expected run, cleaner or intent"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackspider::auth::{AUTH_SCHEMA_VERSION, parse_sshd_syslog_with_ts};
    use blackspider::cleaner::NetworkAttempt;
    use blackspider::events::{
        CommandLifecycleRecord, EVENT_SCHEMA_VERSION, TRACE_SCHEMA_VERSION, TraceEnvelope, TraceStatus,
    };
    use std::fs;

    #[test]
    fn cleaner_correlates_auth_command_lifecycle_and_traces_non_fatally() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        let out = dir.path().join("out");
        fs::create_dir_all(&logs).unwrap();
        fs::create_dir_all(&out).unwrap();

        let paths = Paths {
            honeypot_events: logs.join("events.jsonl"),
            honeypot_syscalls: logs.join("syscalls.jsonl"),
            honeypot_auth: logs.join("auth.jsonl"),
            output_dir: out.clone(),
            embedding_model_dir: dir.path().into(),
            classifier: dir.path().into(),
            transition_matrix: dir.path().into(),
            mitre_bundle: dir.path().into(),
        };

        let fail_auth = parse_sshd_syslog_with_ts(
            "sshd[10]: Failed password for invalid user admin from 198.51.100.7 port 33221 ssh2",
            "2026-12-04T01:57:01.000000Z".into(),
            "auth-f".into(),
        )
        .unwrap();
        let ok_auth = parse_sshd_syslog_with_ts(
            "sshd[11]: Accepted password for deploy from 10.0.0.9 port 55555 ssh2",
            "2026-12-04T01:57:02.000000Z".into(),
            "auth-s".into(),
        )
        .unwrap();

        fs::write(
            &paths.honeypot_auth,
            format!(
                "corrupt-json\n{}\n{}\n",
                serde_json::to_string(&fail_auth).unwrap(),
                serde_json::to_string(&ok_auth).unwrap()
            ),
        )
        .unwrap();
        fs::write(
            &paths.honeypot_events,
            concat!(
                "not-json\n",
                r#"{"schema_version":1,"ts":"2026-12-04T01:57:02.050000Z","session":"sess-99","src_ip":"10.0.0.9","src_port":55555,"event":"session_start","user":"deploy","mode":"interactive"}"#, "\n",
                r#"{"schema_version":1,"ts":"2026-12-04T01:57:03.000000Z","session":"sess-99","src_ip":"10.0.0.9","src_port":55555,"event":"command","command_id":"sess-99-c0001","cmd":"dW5hbWU=","cwd":"/home/deploy"}"#, "\n",
                r#"{"schema_version":1,"ts":"2026-12-04T01:57:03.025000Z","session":"sess-99","src_ip":"10.0.0.9","src_port":55555,"event":"command_end","command_id":"sess-99-c0001","start_ts":"2026-12-04T01:57:03.000000Z","end_ts":"2026-12-04T01:57:03.025000Z","duration_ms":25,"exit_code":0,"trace_status":"captured","trace_bytes":128,"trace_truncated":false,"trace_ref":"syscalls.jsonl#sess-99-c0001"}"#, "\n",
                r#"{"schema_version":1,"ts":"2026-12-04T01:57:04.050000Z","session":"sess-99","src_ip":"10.0.0.9","src_port":55555,"event":"session_end","commands":1}"#, "\n",
            ),
        )
        .unwrap();
        let env = TraceEnvelope {
            schema_version: TRACE_SCHEMA_VERSION,
            ts: "2026-12-04T01:57:03.025000Z".into(),
            session_id: "sess-99".into(),
            command_id: "sess-99-c0001".into(),
            chunk_index: 0,
            is_final: true,
            trace_status: TraceStatus::Captured,
            trace_bytes: 128,
            trace_truncated: false,
            lines: vec![
                r#"123 connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("1.1.1.1")}, 16) = -1 ETIMEDOUT"#.into(),
            ],
        };
        fs::write(
            &paths.honeypot_syscalls,
            format!("corrupt-trace\n{}\n", serde_json::to_string(&env).unwrap()),
        )
        .unwrap();

        let mut events = tailer(&paths, &paths.honeypot_events, "events.offset").unwrap();
        let mut syscalls = tailer(&paths, &paths.honeypot_syscalls, "syscalls.offset").unwrap();
        let mut auth = tailer(&paths, &paths.honeypot_auth, "auth.offset").unwrap();
        let mut auth_corr = AuthCorrelator::default();
        let mut cmd_corr = CommandCorrelator::default();

        clean_once(&paths, &mut events, &mut syscalls, &mut auth, &mut auth_corr, &mut cmd_corr, false).unwrap();

        let auth_out: Vec<AuthEvent> = fs::read_to_string(paths.auth_events())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(auth_out.len(), 3);
        assert_eq!(auth_out[0].schema_version, AUTH_SCHEMA_VERSION);
        assert_eq!(auth_out[1].session_id.as_deref(), Some("sess-99"));
        assert_eq!(auth_out[2].auth_event_id.as_deref(), Some("auth-s"));

        let lifecycle: Vec<CommandLifecycleRecord> = fs::read_to_string(paths.command_telemetry())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lifecycle.len(), 1);
        assert_eq!(lifecycle[0].schema_version, EVENT_SCHEMA_VERSION);
        assert_eq!(lifecycle[0].command_id, "sess-99-c0001");
        assert_eq!(lifecycle[0].session_id, "sess-99");
        assert_eq!(lifecycle[0].typed_command.as_deref(), Some("dW5hbWU="));
        assert_eq!(lifecycle[0].normalized_command.as_deref(), Some("uname"));
        assert_eq!(lifecycle[0].cwd.as_deref(), Some("/home/deploy"));
        assert_eq!(lifecycle[0].exit_code, Some(0));
        assert_eq!(lifecycle[0].duration_ms, 25);
        assert_eq!(lifecycle[0].trace_status, TraceStatus::Captured);
        assert_eq!(lifecycle[0].trace_ref.as_deref(), Some("clean_syscalls.jsonl#sess-99-c0001"));

        let clean_ev: CleanCommand =
            serde_json::from_str(fs::read_to_string(paths.clean_events()).unwrap().trim()).unwrap();
        assert_eq!(clean_ev.command_id.as_deref(), Some("sess-99-c0001"));
        assert_eq!(clean_ev.cwd.as_deref(), Some("/home/deploy"));
        assert_eq!(clean_ev.cmd, "uname");
        assert_eq!(clean_ev.raw.as_deref(), Some("dW5hbWU="));

        let clean_traces: Vec<TraceEnvelope> = fs::read_to_string(paths.clean_syscalls())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(clean_traces, vec![env]);

        assert_eq!(fs::read_to_string(paths.clean_commands()).unwrap().trim(), "uname");
        let net_line = fs::read_to_string(paths.network_attempts()).unwrap();
        let net_val: serde_json::Value = serde_json::from_str(net_line.trim()).unwrap();
        assert_eq!(net_val["session_id"], "sess-99");
        assert_eq!(net_val["command_id"], "sess-99-c0001");
        assert_eq!(net_val["dst_ip"], "1.1.1.1");
        let _ = std::mem::size_of::<NetworkAttempt>();
    }
}
