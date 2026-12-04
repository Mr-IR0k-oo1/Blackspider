//! BlackSpider agent.
//!
//! ```text
//! blackspider [run]             cleaner + intent listener (default)
//! blackspider cleaner           honeypot events -> clean datasets & behavioral detections
//! blackspider intent            clean commands -> intent JSONL
//! blackspider train-intent      train linear intent classifier & transition matrix in Rust
//! blackspider verify-integrity  verify manifest hash chain / HMAC & output batches
//! blackspider storage           inspect raw + agent storage usage and retention policy
//! blackspider eval-detections   evaluate behavioral rule precision, recall, & calibration
//! blackspider analyst           minimal local analyst HTTP/HTML/JSON UI (loopback + Bearer auth)
//! ```

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use blackspider::analyst::{AnalystConfig, serve_analyst};
use blackspider::auth::{AuthCorrelator, AuthEvent, AuthResult, parse_auth_event_line};
use blackspider::classifier::IntentClassifier;
use blackspider::cleaner::{
    CommandCorrelator, TraceNetworkCorrelator, clean_event, parse_firewall_log_line,
    parse_trace_envelope,
};
use blackspider::config::{LimitPolicy, Paths, RetentionConfig};
use blackspider::detect::{
    BehavioralDetector, ObservationBatch, built_in_scenarios, evaluate_scenarios,
};
use blackspider::embedding::EmbeddingModel;
use blackspider::events::{CleanCommand, CommandLifecycleRecord, Event, EventKind, now_rfc3339};
use blackspider::intent::IntentService;
use blackspider::integrity::{
    IntegrityLedger, ManifestKind, load_integrity_key_from_env, verify_manifest,
};
use blackspider::mitre::MitreData;
use blackspider::shell::open_append_no_symlink;
use blackspider::storage::{
    STORAGE_SCHEMA_VERSION, StorageReport, atomic_write, directory_file_bytes, enforce_retention,
};
use blackspider::tail::Tailer;
use blackspider::train::{TrainConfig, default_fine_tune_epochs, train_intent_artifacts};
use blackspider::transition::TransitionModel;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

const CLEANER_POLL: Duration = Duration::from_millis(500);
const INTENT_POLL: Duration = Duration::from_secs(1);
const IDLE_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(5);
const HIGH_WATER_PCT: f64 = 80.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CombinedStorageStatus {
    schema_version: u32,
    ts: String,
    limit_policy: LimitPolicy,
    any_limit_reached: bool,
    any_writes_halted: bool,
    agent_output: StorageReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_honeypot: Option<StorageReport>,
}

fn stream_name(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or("unknown")
}

fn append_sealed(
    path: &Path,
    data: &[u8],
    line_count: usize,
    ledger: &Arc<Mutex<IntegrityLedger>>,
) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let name = stream_name(path);
    let mut guard = ledger.lock().map_err(|_| anyhow::anyhow!("integrity ledger poisoned"))?;
    let mut f = open_append_no_symlink(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let byte_start = f.metadata()?.len();
    f.write_all(data)
        .with_context(|| format!("appending to {}", path.display()))?;
    let _ = f.sync_data();
    guard.record_batch(name, name, byte_start, data, line_count)?;
    Ok(())
}

/// Appends one line per item and seals the batch in the integrity manifest; does nothing if empty.
fn append_lines_sealed<I: IntoIterator<Item = String>>(
    path: &Path,
    lines: I,
    ledger: &Arc<Mutex<IntegrityLedger>>,
) -> Result<()> {
    let mut buf = String::new();
    let mut count = 0usize;
    for line in lines {
        buf.push_str(&line);
        buf.push('\n');
        count += 1;
    }
    if count == 0 {
        Ok(())
    } else {
        append_sealed(path, buf.as_bytes(), count, ledger)
    }
}

fn open_ledger(paths: &Paths) -> Result<Arc<Mutex<IntegrityLedger>>> {
    let key = load_integrity_key_from_env();
    let ledger = IntegrityLedger::open(paths.integrity_manifest(), paths.integrity_state(), key)?;
    Ok(Arc::new(Mutex::new(ledger)))
}

fn output_active_paths(paths: &Paths) -> [PathBuf; 9] {
    [
        paths.clean_commands(),
        paths.clean_events(),
        paths.command_telemetry(),
        paths.network_attempts(),
        paths.auth_events(),
        paths.clean_syscalls(),
        paths.detections(),
        paths.intent_summary(),
        paths.intent_full(),
    ]
}

fn maintain_output_storage(
    paths: &Paths,
    policy: &RetentionConfig,
    ledger: &Arc<Mutex<IntegrityLedger>>,
    warned_high: &mut bool,
    raw_halted_notified: &mut bool,
) -> Result<StorageReport> {
    let active_owned = output_active_paths(paths);
    let active_refs: Vec<&Path> = active_owned.iter().map(PathBuf::as_path).collect();

    let outcome = {
        let mut guard = ledger.lock().map_err(|_| anyhow::anyhow!("integrity ledger poisoned"))?;
        // Rotate integrity_manifest.jsonl itself once it grows past max(max_file_bytes, 64 KiB)
        // so long-running deployments cannot leak disk via the manifest alone.
        let manifest_path = paths.integrity_manifest();
        let manifest_cap = policy.max_file_bytes.max(64 * 1024);
        if let Ok(meta) = fs::symlink_metadata(&manifest_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() >= manifest_cap
            && let Some(rot) = blackspider::storage::rotate_file(&manifest_path, None, None, None)?
            && let Some(rot_name) = rot.file_name().and_then(|n| n.to_str())
        {
            println!("[cleaner] rotated integrity_manifest.jsonl -> {rot_name}");
        }
        let mut manifest_archives = blackspider::storage::list_rotated_files(&manifest_path)?;
        while manifest_archives.len() > policy.max_rotated_files {
            let oldest = manifest_archives.remove(0);
            if fs::remove_file(&oldest.path).is_ok() {
                println!("[cleaner] pruned integrity_manifest archive {}", oldest.name);
            }
        }

        let outcome = enforce_retention(
            &paths.output_dir,
            &active_refs,
            policy,
            policy.output_max_total_bytes,
            None,
            None,
            None,
        )
        .with_context(|| format!("enforcing retention in {}", paths.output_dir.display()))?;

        // Record rotations before prunes so verification resolves prior active batches to rotated names.
        for (stream, rotated_name) in &outcome.rotated {
            guard.record_lifecycle_event(
                ManifestKind::Rotation,
                stream,
                rotated_name,
                &format!("rotated {stream} -> {rotated_name}"),
            )?;
            println!("[cleaner] rotated output {stream} -> {rotated_name}");
        }
        for (stream, pruned_name) in &outcome.pruned {
            guard.record_lifecycle_event(
                ManifestKind::Prune,
                stream,
                pruned_name,
                &format!("pruned {stream} archive {pruned_name}"),
            )?;
            println!("[cleaner] pruned output {stream} archive {pruned_name}");
        }
        outcome
    };

    if outcome.report.usage_pct >= HIGH_WATER_PCT && !*warned_high {
        eprintln!(
            "[cleaner] warning: agent_output at {:.1}% ({} / {} bytes)",
            outcome.report.usage_pct, outcome.report.total_bytes, outcome.report.budget_bytes
        );
        *warned_high = true;
    } else if outcome.report.usage_pct < HIGH_WATER_PCT {
        *warned_high = false;
    }

    let raw_report: Option<StorageReport> = fs::read_to_string(paths.raw_storage_status())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let raw_halted = raw_report.as_ref().is_some_and(|r| r.writes_halted);
    if raw_halted && !*raw_halted_notified {
        eprintln!("[cleaner] warning: honeypot raw storage reports writes_halted=true");
        *raw_halted_notified = true;
    } else if !raw_halted {
        *raw_halted_notified = false;
    }

    let combined = CombinedStorageStatus {
        schema_version: STORAGE_SCHEMA_VERSION,
        ts: now_rfc3339(),
        limit_policy: policy.limit_policy,
        any_limit_reached: outcome.report.limit_reached
            || raw_report.as_ref().is_some_and(|r| r.limit_reached),
        any_writes_halted: outcome.report.writes_halted || raw_halted,
        agent_output: outcome.report.clone(),
        raw_honeypot: raw_report,
    };
    let json = serde_json::to_vec_pretty(&combined)?;
    atomic_write(&paths.storage_status(), &json)
        .with_context(|| format!("writing {}", paths.storage_status().display()))?;

    Ok(outcome.report)
}

fn record_raw_truncations(
    events: &mut Tailer,
    syscalls: &mut Tailer,
    auth: &mut Tailer,
    ledger: &Arc<Mutex<IntegrityLedger>>,
) -> Result<()> {
    for (stream, tail) in [
        ("raw:events.jsonl", events),
        ("raw:syscalls.jsonl", syscalls),
        ("raw:auth.jsonl", auth),
    ] {
        if let Some((prev_off, new_len)) = tail.take_truncation_event() {
            let file_name = stream.trim_start_matches("raw:");
            eprintln!(
                "[cleaner] WARNING: raw file {} truncated in place ({prev_off} -> {new_len} bytes)",
                tail.path().display()
            );
            let mut guard = ledger.lock().map_err(|_| anyhow::anyhow!("integrity ledger poisoned"))?;
            guard.record_lifecycle_event(
                ManifestKind::TruncationDetected,
                stream,
                file_name,
                &format!("truncated from {prev_off} to {new_len} bytes"),
            )?;
        }
    }
    Ok(())
}

fn record_raw_batch(
    stream: &str,
    file_name: &str,
    byte_start: u64,
    lines: &[String],
    ledger: &Arc<Mutex<IntegrityLedger>>,
) -> Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let joined = lines.join("\n");
    let mut guard = ledger.lock().map_err(|_| anyhow::anyhow!("integrity ledger poisoned"))?;
    guard.record_batch(stream, file_name, byte_start, joined.as_bytes(), lines.len())?;
    Ok(())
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
    lifecycle_records: &mut Vec<CommandLifecycleRecord>,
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
                if let Some(lifecycle) = cmd_corr.on_event(&ev) {
                    lifecycle_records.push(lifecycle);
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

#[allow(clippy::too_many_arguments)]
fn clean_once(
    paths: &Paths,
    events: &mut Tailer,
    syscalls: &mut Tailer,
    auth: &mut Tailer,
    fw: Option<&mut Tailer>,
    auth_corr: &mut AuthCorrelator,
    cmd_corr: &mut CommandCorrelator,
    net_corr: &mut TraceNetworkCorrelator,
    detector: &mut BehavioralDetector,
    ledger: &Arc<Mutex<IntegrityLedger>>,
    policy: &RetentionConfig,
    warned_high: &mut bool,
    raw_halted_notified: &mut bool,
    wait_for_session: bool,
) -> Result<bool> {
    // Always evaluate storage cap first so HaltWrites stops before consuming raw queues.
    let pre_report = maintain_output_storage(paths, policy, ledger, warned_high, raw_halted_notified)?;
    if pre_report.writes_halted {
        return Ok(true);
    }

    let events_start = events.offset();
    let syscalls_start = syscalls.offset();
    let auth_start = auth.offset();

    let mut raw_events = events.read_new_lines()?;
    let raw_auth_lines = auth.read_new_lines()?;
    record_raw_truncations(events, syscalls, auth, ledger)?;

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
    let mut lifecycle_records = Vec::new();
    ingest_shell_events(&raw_events, auth_corr, cmd_corr, &mut parsed_events, &mut lifecycle_records);

    if wait_for_session && has_unmatched_auth(&raw_auth, auth_corr) {
        for _ in 0..5 {
            sleep(Duration::from_millis(20));
            let extra = events.read_new_lines()?;
            record_raw_truncations(events, syscalls, auth, ledger)?;
            if extra.is_empty() {
                continue;
            }
            ingest_shell_events(&extra, auth_corr, cmd_corr, &mut parsed_events, &mut lifecycle_records);
            raw_events.extend(extra);
            if !has_unmatched_auth(&raw_auth, auth_corr) {
                break;
            }
        }
    }

    record_raw_batch("raw:events.jsonl", "events.jsonl", events_start, &raw_events, ledger)?;
    record_raw_batch("raw:auth.jsonl", "auth.jsonl", auth_start, &raw_auth_lines, ledger)?;

    let clean: Vec<CleanCommand> = raw_events.iter().filter_map(|l| clean_event(l)).collect();
    append_lines_sealed(&paths.clean_commands(), clean.iter().map(|c| c.cmd.clone()), ledger)?;
    append_lines_sealed(
        &paths.clean_events(),
        clean.iter().map(|c| serde_json::to_string(c).unwrap_or_default()),
        ledger,
    )?;
    append_lines_sealed(
        &paths.command_telemetry(),
        lifecycle_records.iter().filter_map(|lc| serde_json::to_string(lc).ok()),
        ledger,
    )?;

    let mut correlated_auth: Vec<AuthEvent> = Vec::with_capacity(raw_auth.len());
    let mut out_auth: Vec<String> = Vec::with_capacity(raw_auth.len());
    for a in raw_auth.drain(..) {
        let correlated = auth_corr.correlate_auth(a);
        if let Ok(line) = serde_json::to_string(&correlated) {
            out_auth.push(line);
        }
        correlated_auth.push(correlated);
    }
    for ev in &parsed_events {
        if matches!(ev.kind, EventKind::SessionEnd { .. })
            && let Some(end_ev) = auth_corr.on_shell_event(ev)
        {
            if let Ok(line) = serde_json::to_string(&end_ev) {
                out_auth.push(line);
            }
            correlated_auth.push(end_ev);
        }
    }
    append_lines_sealed(&paths.auth_events(), out_auth, ledger)?;
    events.commit()?;
    auth.commit()?;

    let raw_traces = syscalls.read_new_lines()?;
    record_raw_truncations(events, syscalls, auth, ledger)?;
    record_raw_batch("raw:syscalls.jsonl", "syscalls.jsonl", syscalls_start, &raw_traces, ledger)?;

    let mut parsed_traces = Vec::new();
    let mut clean_traces = Vec::new();
    let mut parsed_attempts = Vec::new();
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
        for a in net_corr.on_trace_envelope(&env) {
            if let Ok(json) = serde_json::to_string(&a) {
                attempts.push(json);
                parsed_attempts.push(a);
            }
        }
        if let Ok(json) = serde_json::to_string(&env) {
            clean_traces.push(json);
        }
        parsed_traces.push(env);
    }
    if malformed_traces > 0 {
        eprintln!("[cleaner] skipped {malformed_traces} malformed trace envelope line(s)");
    }
    if let Some(fw_tail) = fw {
        let fw_start = fw_tail.offset();
        let fw_lines = fw_tail.read_new_lines()?;
        if let Some((prev_off, new_len)) = fw_tail.take_truncation_event() {
            eprintln!(
                "[cleaner] WARNING: firewall log {} truncated in place ({prev_off} -> {new_len} bytes)",
                fw_tail.path().display()
            );
            let mut guard = ledger.lock().map_err(|_| anyhow::anyhow!("integrity ledger poisoned"))?;
            guard.record_lifecycle_event(
                ManifestKind::TruncationDetected,
                "raw:firewall.log",
                "firewall.log",
                &format!("truncated from {prev_off} to {new_len} bytes"),
            )?;
        }
        record_raw_batch("raw:firewall.log", "firewall.log", fw_start, &fw_lines, ledger)?;
        for line in fw_lines {
            if let Some(a) = parse_firewall_log_line(&line)
                && let Ok(json) = serde_json::to_string(&a)
            {
                attempts.push(json);
                parsed_attempts.push(a);
            }
        }
        fw_tail.commit()?;
    }
    append_lines_sealed(&paths.network_attempts(), attempts, ledger)?;
    append_lines_sealed(&paths.clean_syscalls(), clean_traces, ledger)?;
    syscalls.commit()?;

    // Evaluate session- and campaign-level behavioral detections over all correlated streams.
    let batch = ObservationBatch {
        auth_events: &correlated_auth,
        commands: &clean,
        lifecycles: &lifecycle_records,
        traces: &parsed_traces,
        network_attempts: &parsed_attempts,
    };
    let detections = detector.evaluate_batch(&batch);
    append_lines_sealed(
        &paths.detections(),
        detections.iter().filter_map(|d| serde_json::to_string(d).ok()),
        ledger,
    )?;

    let post_report = maintain_output_storage(paths, policy, ledger, warned_high, raw_halted_notified)?;
    Ok(post_report.writes_halted)
}

fn run_cleaner_with(
    paths: &Paths,
    ledger: Arc<Mutex<IntegrityLedger>>,
    halted_flag: Arc<AtomicBool>,
) -> Result<()> {
    fs::create_dir_all(&paths.output_dir)
        .with_context(|| format!("creating {}", paths.output_dir.display()))?;
    let policy = RetentionConfig::from_env();
    let mut events = tailer(paths, &paths.honeypot_events, "events.offset")?;
    let mut syscalls = tailer(paths, &paths.honeypot_syscalls, "syscalls.offset")?;
    let mut auth = tailer(paths, &paths.honeypot_auth, "auth.offset")?;
    let mut fw = paths
        .firewall_log
        .as_deref()
        .map(|p| tailer(paths, p, "firewall.offset"))
        .transpose()?;
    let mut auth_corr = AuthCorrelator::default();
    let mut cmd_corr = CommandCorrelator::default();
    let mut net_corr = TraceNetworkCorrelator::default();
    let mut detector = BehavioralDetector::from_pinned_mitre()?;
    let mut warned_high = false;
    let mut raw_halted_notified = false;
    let mut last_maintenance = Instant::now();

    let report = maintain_output_storage(
        paths,
        &policy,
        &ledger,
        &mut warned_high,
        &mut raw_halted_notified,
    )?;
    halted_flag.store(report.writes_halted, Ordering::Relaxed);
    let mut was_halted = report.writes_halted;

    println!("[+] Command Cleaner Running");
    loop {
        if last_maintenance.elapsed() >= IDLE_MAINTENANCE_INTERVAL
            || events.path().exists()
            || syscalls.path().exists()
            || auth.path().exists()
            || fw.as_ref().is_some_and(|t| t.path().exists())
        {
            let halted = clean_once(
                paths,
                &mut events,
                &mut syscalls,
                &mut auth,
                fw.as_mut(),
                &mut auth_corr,
                &mut cmd_corr,
                &mut net_corr,
                &mut detector,
                &ledger,
                &policy,
                &mut warned_high,
                &mut raw_halted_notified,
                true,
            )?;
            halted_flag.store(halted, Ordering::Relaxed);
            if halted && !was_halted {
                eprintln!("[cleaner] output storage limit reached under halt_writes; pausing writes");
            } else if !halted && was_halted {
                eprintln!("[cleaner] output storage below limit; resuming writes");
            }
            was_halted = halted;
            last_maintenance = Instant::now();
        }
        sleep(CLEANER_POLL);
    }
}

fn run_cleaner(paths: &Paths) -> Result<()> {
    fs::create_dir_all(&paths.output_dir)
        .with_context(|| format!("creating {}", paths.output_dir.display()))?;
    let ledger = open_ledger(paths)?;
    run_cleaner_with(paths, ledger, Arc::new(AtomicBool::new(false)))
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

fn run_intent_with(
    paths: &Paths,
    ledger: Arc<Mutex<IntegrityLedger>>,
    halted_flag: Arc<AtomicBool>,
) -> Result<()> {
    println!("Loading MITRE dataset...");
    let mitre = MitreData::load(&paths.mitre_bundle)?;
    println!("Total Tactics: {}", mitre.tactics.len());
    println!("Total Linux Techniques: {}", mitre.techniques.len());

    let embedder = EmbeddingModel::load(&paths.embedding_model_dir)?;
    let classifier = IntentClassifier::load(&paths.classifier)?;
    let transitions = TransitionModel::load(&paths.transition_matrix)?;
    let mut service = IntentService::new(mitre, embedder, classifier, transitions);

    let input = paths.clean_events();
    fs::create_dir_all(&paths.output_dir)?;
    if !input.exists() {
        let _ = open_append_no_symlink(&input)?;
    }

    println!("\nIntent AI File Listener Started");
    println!("Watching: {}", input.display());
    println!("{}", "-".repeat(50));

    let mut tail = tailer(paths, &input, "clean_events.offset")?;
    loop {
        if halted_flag.load(Ordering::Relaxed) {
            sleep(INTENT_POLL);
            continue;
        }
        for line in tail.read_new_lines()? {
            if halted_flag.load(Ordering::Relaxed) {
                break;
            }
            let Ok(cmd) = serde_json::from_str::<CleanCommand>(&line) else { continue };
            analyze(&mut service, paths, &cmd, &ledger)?;
        }
        tail.commit()?;
        sleep(INTENT_POLL);
    }
}

fn run_intent(paths: &Paths) -> Result<()> {
    fs::create_dir_all(&paths.output_dir)?;
    let ledger = open_ledger(paths)?;
    run_intent_with(paths, ledger, Arc::new(AtomicBool::new(false)))
}

fn analyze(
    service: &mut IntentService<EmbeddingModel>,
    paths: &Paths,
    cmd: &CleanCommand,
    ledger: &Arc<Mutex<IntegrityLedger>>,
) -> Result<()> {
    // Naive UTC ISO-8601 with microseconds, e.g. 2026-11-28T10:15:02.418233.
    let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6f").to_string();
    let src_ip = cmd.src_ip.as_deref();

    let result = match service.analyze_command(&cmd.session, &cmd.cmd) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[{timestamp}] {} -> analysis failed: {e:#}", cmd.cmd);
            return Ok(());
        }
    };

    println!(
        "[{timestamp}] {} {} -> {} (conf={})",
        cmd.session, cmd.cmd, result.predicted_tactic_id, result.confidence
    );

    let command_id = cmd.command_id.as_deref();
    let summary = SummaryEntry {
        timestamp: &timestamp,
        command_ts: &cmd.ts,
        command_id,
        src_ip,
        result: &result,
    };
    append_lines_sealed(&paths.intent_summary(), [serde_json::to_string(&summary)?], ledger)?;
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
    append_lines_sealed(&paths.intent_full(), [serde_json::to_string(&full)?], ledger)
}

/// Runs both workers. If either stops, the process exits non-zero so the
/// container's restart policy brings the whole agent back.
fn run_all() -> Result<()> {
    let base_paths = Paths::from_env();
    fs::create_dir_all(&base_paths.output_dir)
        .with_context(|| format!("creating {}", base_paths.output_dir.display()))?;
    let ledger = open_ledger(&base_paths)?;
    let halted_flag = Arc::new(AtomicBool::new(false));

    let cleaner_ledger = Arc::clone(&ledger);
    let cleaner_halted = Arc::clone(&halted_flag);
    let intent_ledger = Arc::clone(&ledger);
    let intent_halted = Arc::clone(&halted_flag);

    let mut workers = vec![
        (
            "cleaner",
            thread::Builder::new()
                .name("cleaner".into())
                .spawn(move || run_cleaner_with(&Paths::from_env(), cleaner_ledger, cleaner_halted))?,
        ),
        (
            "intent",
            thread::Builder::new()
                .name("intent".into())
                .spawn(move || run_intent_with(&Paths::from_env(), intent_ledger, intent_halted))?,
        ),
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

fn cmd_verify_integrity(paths: &Paths) -> Result<()> {
    let key = load_integrity_key_from_env();
    let hmac_mode = if key.is_some() { "hmac+chain" } else { "chain-only" };
    let report = verify_manifest(&paths.output_dir, &paths.integrity_manifest(), key.as_deref())?;
    let out = serde_json::json!({
        "status": "ok",
        "mode": hmac_mode,
        "manifest": paths.integrity_manifest().display().to_string(),
        "report": report,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn cmd_storage(paths: &Paths) -> Result<()> {
    let policy = RetentionConfig::from_env();
    if let Ok(existing) = fs::read_to_string(paths.storage_status()) {
        println!("{existing}");
        return Ok(());
    }
    let raw_report: Option<StorageReport> = fs::read_to_string(paths.raw_storage_status())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let output_bytes = directory_file_bytes(&paths.output_dir);
    let out = serde_json::json!({
        "schema_version": STORAGE_SCHEMA_VERSION,
        "ts": now_rfc3339(),
        "limit_policy": policy.limit_policy,
        "output_dir": paths.output_dir.display().to_string(),
        "output_total_bytes": output_bytes,
        "output_budget_bytes": policy.output_max_total_bytes,
        "raw_honeypot": raw_report,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn cmd_eval_detections() -> Result<()> {
    let metrics = evaluate_scenarios(&built_in_scenarios())?;
    println!("{}", serde_json::to_string_pretty(&metrics)?);
    Ok(())
}

fn cmd_analyst(paths: &Paths) -> Result<()> {
    let default_out = if std::env::var_os("BLACKSPIDER_OUTPUT_DIR").is_none()
        && Path::new("agent_output").is_dir()
    {
        PathBuf::from("agent_output")
    } else {
        paths.output_dir.clone()
    };
    let raw_dir = paths
        .honeypot_events
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);
    let mut cfg = AnalystConfig::from_env(default_out, raw_dir)?;

    let mut args = std::env::args().skip(2);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--fixture" => cfg.use_fixture = true,
            "--allow-remote" => cfg.allow_remote = true,
            "--allow-raw-logs" => cfg.allow_raw_logs = true,
            "--bind" => {
                let val = args.next().context("--bind requires <ip:port>")?;
                cfg.bind = val.parse().with_context(|| format!("invalid --bind {val:?}"))?;
            }
            "--output-dir" => {
                let val = args.next().context("--output-dir requires <path>")?;
                cfg.output_dir = PathBuf::from(val);
            }
            "--token-file" => {
                let val = args.next().context("--token-file requires <path>")?;
                let tok = fs::read_to_string(&val)
                    .with_context(|| format!("reading --token-file {val:?}"))?
                    .trim()
                    .to_owned();
                if tok.is_empty() {
                    bail!("--token-file {val:?} is empty");
                }
                cfg.token = tok;
                cfg.token_was_explicit = true;
            }
            other => bail!(
                "unknown analyst flag {other:?}; expected --fixture, --bind <ip:port>, --allow-remote, --allow-raw-logs, --output-dir <path>, or --token-file <path>"
            ),
        }
    }

    serve_analyst(&cfg)
}

fn cmd_train_intent() -> Result<()> {
    let mut cfg = TrainConfig {
        corpus_path: None,
        model_dir: std::env::var_os("BLACKSPIDER_EMBEDDING_MODEL")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("assets/models/minilm")),
        out_classifier: std::env::var_os("BLACKSPIDER_CLASSIFIER")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("assets/trained_models/classifier.json")),
        out_transitions: std::env::var_os("BLACKSPIDER_TRANSITION_MATRIX")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("assets/data/transition_matrix.json")),
        out_mitre: std::env::var_os("BLACKSPIDER_MITRE_BUNDLE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("assets/data/enterprise-attack.json")),
        fine_tune_bert: true,
        epochs: default_fine_tune_epochs(),
    };

    let mut args = std::env::args().skip(2);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--corpus" => {
                let val = args.next().context("--corpus requires <path>")?;
                cfg.corpus_path = Some(PathBuf::from(val));
            }
            "--model-dir" => {
                let val = args.next().context("--model-dir requires <path>")?;
                cfg.model_dir = PathBuf::from(val);
            }
            "--out-classifier" => {
                let val = args.next().context("--out-classifier requires <path>")?;
                cfg.out_classifier = PathBuf::from(val);
            }
            "--out-transitions" => {
                let val = args.next().context("--out-transitions requires <path>")?;
                cfg.out_transitions = PathBuf::from(val);
            }
            "--out-mitre" => {
                let val = args.next().context("--out-mitre requires <path>")?;
                cfg.out_mitre = PathBuf::from(val);
            }
            "--linear-only" => cfg.fine_tune_bert = false,
            "--epochs" => {
                let val = args.next().context("--epochs requires <n>")?;
                cfg.epochs = val.parse().with_context(|| format!("invalid --epochs {val:?}"))?;
            }
            other => bail!(
                "unknown train-intent flag {other:?}; expected --corpus, --model-dir, --out-classifier, --out-transitions, --out-mitre, --linear-only, or --epochs"
            ),
        }
    }

    let report = train_intent_artifacts(&cfg)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn print_usage() {
    println!(
        "BlackSpider agent\n\n\
         Usage:\n  \
         blackspider [run]             cleaner + intent listener (default)\n  \
         blackspider cleaner           honeypot events -> clean datasets & behavioral detections\n  \
         blackspider intent            clean commands -> intent JSONL\n  \
         blackspider train-intent      fine-tune MiniLM BERT + train classifier & transitions in Rust\n  \
         blackspider verify-integrity  verify manifest hash chain / HMAC & output batches\n  \
         blackspider storage           inspect raw + agent storage usage and retention policy\n  \
         blackspider eval-detections   evaluate behavioral rule precision, recall, & calibration\n  \
         blackspider analyst           minimal local analyst HTTP/HTML/JSON UI (loopback + Bearer auth)\n  \
         blackspider help              show this usage summary"
    );
}

fn main() -> Result<()> {
    let cmd = std::env::args().nth(1);
    let paths = Paths::from_env();
    match cmd.as_deref() {
        None | Some("run") => run_all(),
        Some("cleaner") => run_cleaner(&paths),
        Some("intent") => run_intent(&paths),
        Some("train-intent") => cmd_train_intent(),
        Some("verify-integrity") => cmd_verify_integrity(&paths),
        Some("storage") => cmd_storage(&paths),
        Some("eval-detections") => cmd_eval_detections(),
        Some("analyst") => cmd_analyst(&paths),
        Some("help" | "--help" | "-h") => {
            print_usage();
            Ok(())
        }
        Some(other) => bail!(
            "unknown command {other:?}; expected run, cleaner, intent, train-intent, verify-integrity, storage, eval-detections, analyst, or help"
        ),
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

    fn test_paths(dir: &Path) -> Paths {
        let logs = dir.join("logs");
        let out = dir.join("out");
        fs::create_dir_all(&logs).unwrap();
        fs::create_dir_all(&out).unwrap();
        Paths {
            honeypot_events: logs.join("events.jsonl"),
            honeypot_syscalls: logs.join("syscalls.jsonl"),
            honeypot_auth: logs.join("auth.jsonl"),
            output_dir: out,
            embedding_model_dir: dir.into(),
            classifier: dir.into(),
            transition_matrix: dir.into(),
            mitre_bundle: dir.into(),
            firewall_log: None,
        }
    }

    #[test]
    fn cleaner_correlates_auth_command_lifecycle_and_traces_non_fatally() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());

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
        let mut net_corr = TraceNetworkCorrelator::default();
        let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
        let ledger = open_ledger(&paths).unwrap();
        let policy = RetentionConfig::default();
        let mut warned = false;
        let mut raw_warned = false;

        let halted = clean_once(
            &paths,
            &mut events,
            &mut syscalls,
            &mut auth,
            None,
            &mut auth_corr,
            &mut cmd_corr,
            &mut net_corr,
            &mut detector,
            &ledger,
            &policy,
            &mut warned,
            &mut raw_warned,
            false,
        )
        .unwrap();
        assert!(!halted);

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
        assert_eq!(net_val["schema_version"], 1);
        assert_eq!(net_val["ts"], "2026-12-04T01:57:03.025000Z");
        assert_eq!(net_val["source"], "syscall_trace");
        assert_eq!(net_val["session_id"], "sess-99");
        assert_eq!(net_val["command_id"], "sess-99-c0001");
        assert_eq!(net_val["protocol"], "tcp");
        assert_eq!(net_val["outcome"], "timed_out");
        assert_eq!(net_val["dst_ip"], "1.1.1.1");
        assert_eq!(net_val["dst_port"], 80);
        let _ = std::mem::size_of::<NetworkAttempt>();

        // Verify chained manifest, behavioral detections, and storage_status.json.
        let dets: Vec<blackspider::detect::DetectionRecord> = fs::read_to_string(paths.detections())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(dets.iter().any(|d| d.rule_id == "BS-OBF-001" && d.supporting_event_ids.contains(&"sess-99-c0001".to_owned())));
        assert!(dets.iter().any(|d| d.rule_id == "BS-C2-001" && d.session_id.as_deref() == Some("sess-99") && d.campaign_key == "src:10.0.0.9"));

        let report = verify_manifest(&paths.output_dir, &paths.integrity_manifest(), None).unwrap();
        assert!(report.entries_checked >= 6);
        assert!(report.batches_verified >= 5);
        assert!(paths.storage_status().exists());
    }

    #[test]
    fn cleaner_rotates_verifies_hmac_and_detects_tampering_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());
        let hmac_key = b"unit-test-hmac-secret-key".to_vec();

        let policy = RetentionConfig {
            max_file_bytes: 280,
            max_rotated_files: 2,
            max_age_secs: 3600,
            raw_max_total_bytes: 65536,
            output_max_total_bytes: 65536,
            limit_policy: LimitPolicy::RotateAndPrune,
        };

        let mut events = tailer(&paths, &paths.honeypot_events, "events.offset").unwrap();
        let mut syscalls = tailer(&paths, &paths.honeypot_syscalls, "syscalls.offset").unwrap();
        let mut auth = tailer(&paths, &paths.honeypot_auth, "auth.offset").unwrap();
        let mut auth_corr = AuthCorrelator::default();
        let mut cmd_corr = CommandCorrelator::default();
        let mut net_corr = TraceNetworkCorrelator::default();
        let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
        let mut warned = false;
        let mut raw_warned = false;

        let mut ledger = Arc::new(Mutex::new(
            IntegrityLedger::open(paths.integrity_manifest(), paths.integrity_state(), Some(hmac_key.clone()))
                .unwrap(),
        ));

        // 1. Emit several batches triggering output rotation and pruning.
        let mut ev_file = fs::OpenOptions::new().create(true).append(true).open(&paths.honeypot_events).unwrap();
        for i in 0..10 {
            let cmd_line = serde_json::json!({
                "schema_version": 1,
                "ts": format!("2026-12-04T02:00:{i:02}.000000Z"),
                "session": "sess-rot",
                "src_ip": "10.0.0.5",
                "src_port": 4444,
                "event": "command",
                "command_id": format!("sess-rot-c{i:04}"),
                "cmd": "aWQ7IGVjaG8gdGVzdA==",
                "cwd": "/home/deploy"
            });
            writeln!(ev_file, "{cmd_line}").unwrap();
            ev_file.flush().unwrap();

            clean_once(
                &paths,
                &mut events,
                &mut syscalls,
                &mut auth,
                None,
                &mut auth_corr,
                &mut cmd_corr,
                &mut net_corr,
                &mut detector,
                &ledger,
                &policy,
                &mut warned,
                &mut raw_warned,
                false,
            )
            .unwrap();
        }
        drop(ev_file);

        let v1 = verify_manifest(&paths.output_dir, &paths.integrity_manifest(), Some(&hmac_key)).unwrap();
        assert!(v1.batches_verified > 0);
        assert!(v1.skipped_missing_or_pruned > 0);

        // 2. Simulate restart with partial write + raw file in-place truncation.
        fs::write(&paths.honeypot_events, "{\"partial\":").unwrap();
        drop(events);
        drop(ledger);

        let mut events = tailer(&paths, &paths.honeypot_events, "events.offset").unwrap();
        ledger = Arc::new(Mutex::new(
            IntegrityLedger::open(paths.integrity_manifest(), paths.integrity_state(), Some(hmac_key.clone()))
                .unwrap(),
        ));
        clean_once(
            &paths,
            &mut events,
            &mut syscalls,
            &mut auth,
            None,
            &mut auth_corr,
            &mut cmd_corr,
            &mut net_corr,
            &mut detector,
            &ledger,
            &policy,
            &mut warned,
            &mut raw_warned,
            false,
        )
        .unwrap();

        let manifest_text = fs::read_to_string(paths.integrity_manifest()).unwrap();
        assert!(manifest_text.contains("\"truncation_detected\""));
        verify_manifest(&paths.output_dir, &paths.integrity_manifest(), Some(&hmac_key)).unwrap();

        // 3. Alter a byte in an active output file and confirm verify_manifest catches tampering.
        let mut clean_bytes = fs::read(paths.clean_commands()).unwrap();
        clean_bytes[0] ^= 0xff;
        fs::write(paths.clean_commands(), clean_bytes).unwrap();
        let err = verify_manifest(&paths.output_dir, &paths.integrity_manifest(), Some(&hmac_key))
            .unwrap_err()
            .to_string();
        assert!(err.contains("tampering detected") || err.contains("truncated"), "unexpected err: {err}");
    }

    #[test]
    fn halt_writes_policy_pauses_cleaning_without_losing_queued_events() {
        let dir = tempfile::tempdir().unwrap();
        let paths = test_paths(dir.path());

        // Pre-fill output_dir past budget so halt_writes triggers immediately.
        fs::write(paths.output_dir.join("seed.dat"), vec![b'z'; 10000]).unwrap();
        fs::write(
            &paths.honeypot_events,
            concat!(
                r#"{"schema_version":1,"ts":"2026-12-04T02:10:00.000000Z","session":"s-h","src_ip":"10.0.0.1","src_port":2222,"event":"command","command_id":"s-h-c0001","cmd":"dW5hbWU=","cwd":"/home/deploy"}"#,
                "\n"
            ),
        )
        .unwrap();

        let policy = RetentionConfig {
            max_file_bytes: 1024,
            max_rotated_files: 2,
            max_age_secs: 3600,
            raw_max_total_bytes: 8192,
            output_max_total_bytes: 8192,
            limit_policy: LimitPolicy::HaltWrites,
        };

        let mut events = tailer(&paths, &paths.honeypot_events, "events.offset").unwrap();
        let mut syscalls = tailer(&paths, &paths.honeypot_syscalls, "syscalls.offset").unwrap();
        let mut auth = tailer(&paths, &paths.honeypot_auth, "auth.offset").unwrap();
        let mut auth_corr = AuthCorrelator::default();
        let mut cmd_corr = CommandCorrelator::default();
        let mut net_corr = TraceNetworkCorrelator::default();
        let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
        let ledger = open_ledger(&paths).unwrap();
        let mut warned = false;
        let mut raw_warned = false;

        let halted = clean_once(
            &paths,
            &mut events,
            &mut syscalls,
            &mut auth,
            None,
            &mut auth_corr,
            &mut cmd_corr,
            &mut net_corr,
            &mut detector,
            &ledger,
            &policy,
            &mut warned,
            &mut raw_warned,
            false,
        )
        .unwrap();
        assert!(halted);
        assert_eq!(events.offset(), 0, "tailer must not advance past un-emitted events");
        assert!(!paths.clean_events().exists());

        // Free space and resume: queued event must be emitted cleanly.
        fs::remove_file(paths.output_dir.join("seed.dat")).unwrap();
        let halted_after = clean_once(
            &paths,
            &mut events,
            &mut syscalls,
            &mut auth,
            None,
            &mut auth_corr,
            &mut cmd_corr,
            &mut net_corr,
            &mut detector,
            &ledger,
            &policy,
            &mut warned,
            &mut raw_warned,
            false,
        )
        .unwrap();
        assert!(!halted_after);
        assert!(events.offset() > 0);
        assert_eq!(fs::read_to_string(paths.clean_commands()).unwrap().trim(), "uname");
    }

    #[test]
    fn cleaner_tails_optional_firewall_log_for_non_shell_egress() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = test_paths(dir.path());
        let fw_path = dir.path().join("firewall.log");
        fs::write(
            &fw_path,
            concat!(
                "kernel: eth0: unrelated line\n",
                "2026-12-04T06:30:01Z host kernel: BLACKSPIDER_EGRESS_DROP: IN=br-honeynet OUT=eth0 SRC=172.30.99.2 DST=198.51.100.77 LEN=60 PROTO=TCP SPT=55555 DPT=8443 SYN\n",
                "2026-12-04T06:30:02Z host kernel: BLACKSPIDER_EGRESS_DROP: IN=br-honeynet OUT=eth0 SRC=172.30.99.2 DST=169.254.169.254 LEN=84 PROTO=ICMP TYPE=8 CODE=0\n"
            ),
        )
        .unwrap();
        paths.firewall_log = Some(fw_path.clone());

        let mut events = tailer(&paths, &paths.honeypot_events, "events.offset").unwrap();
        let mut syscalls = tailer(&paths, &paths.honeypot_syscalls, "syscalls.offset").unwrap();
        let mut auth = tailer(&paths, &paths.honeypot_auth, "auth.offset").unwrap();
        let mut fw = tailer(&paths, &fw_path, "firewall.offset").unwrap();
        let mut auth_corr = AuthCorrelator::default();
        let mut cmd_corr = CommandCorrelator::default();
        let mut net_corr = TraceNetworkCorrelator::default();
        let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
        let ledger = open_ledger(&paths).unwrap();
        let policy = RetentionConfig::default();
        let mut warned = false;
        let mut raw_warned = false;

        let halted = clean_once(
            &paths,
            &mut events,
            &mut syscalls,
            &mut auth,
            Some(&mut fw),
            &mut auth_corr,
            &mut cmd_corr,
            &mut net_corr,
            &mut detector,
            &ledger,
            &policy,
            &mut warned,
            &mut raw_warned,
            false,
        )
        .unwrap();
        assert!(!halted);

        let lines: Vec<NetworkAttempt> = fs::read_to_string(paths.network_attempts())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].source, blackspider::cleaner::NetworkSource::HostFirewall);
        assert_eq!(lines[0].protocol, "tcp");
        assert_eq!(lines[0].dst_ip, "198.51.100.77");
        assert_eq!(lines[0].dst_port, Some(8443));
        assert_eq!(lines[0].outcome, blackspider::cleaner::NetworkOutcome::Denied);
        assert_eq!(lines[1].protocol, "icmp");
        assert_eq!(lines[1].dst_ip, "169.254.169.254");
        assert_eq!(lines[1].command_id, None);

        verify_manifest(&paths.output_dir, &paths.integrity_manifest(), None).unwrap();
    }
}
