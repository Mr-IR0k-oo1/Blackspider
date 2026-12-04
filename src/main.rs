//! BlackSpider agent.
//!
//! ```text
//! blackspider [run]     cleaner + intent listener (default)
//! blackspider cleaner   honeypot events → clean datasets
//! blackspider intent    clean commands → intent JSONL
//! ```

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::thread::{self, sleep};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use blackspider::classifier::IntentClassifier;
use blackspider::cleaner::{clean_event, extract_network_attempt};
use blackspider::config::Paths;
use blackspider::embedding::EmbeddingModel;
use blackspider::events::CleanCommand;
use blackspider::intent::IntentService;
use blackspider::mitre::MitreData;
use blackspider::tail::Tailer;
use blackspider::transition::TransitionModel;
use indexmap::IndexMap;
use serde::Serialize;

const CLEANER_POLL: Duration = Duration::from_millis(500);
const INTENT_POLL: Duration = Duration::from_secs(1);

fn append(path: &Path, data: &[u8]) -> Result<()> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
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

fn run_cleaner(paths: &Paths) -> Result<()> {
    std::fs::create_dir_all(&paths.output_dir)
        .with_context(|| format!("creating {}", paths.output_dir.display()))?;
    let mut events = tailer(paths, &paths.honeypot_events, "events.offset")?;
    let mut syscalls = tailer(paths, &paths.honeypot_syscalls, "syscalls.offset")?;

    println!("[+] Command Cleaner Running");
    loop {
        let clean: Vec<CleanCommand> = events.read_new_lines()?.iter().filter_map(|l| clean_event(l)).collect();
        append_lines(&paths.clean_commands(), clean.iter().map(|c| c.cmd.clone()))?;
        append_lines(&paths.clean_events(), clean.iter().map(|c| serde_json::to_string(c).unwrap_or_default()))?;
        events.commit()?;

        let calls = syscalls.read_new_lines()?;
        let attempts: Vec<String> = calls
            .iter()
            .filter_map(|l| extract_network_attempt(l))
            .filter_map(|a| serde_json::to_string(&a).ok())
            .collect();
        append_lines(&paths.network_attempts(), attempts)?;
        append_lines(&paths.clean_syscalls(), calls.into_iter().filter(|l| !l.trim().is_empty()))?;
        syscalls.commit()?;

        sleep(CLEANER_POLL);
    }
}

#[derive(Serialize)]
struct SummaryEntry<'a, T: Serialize> {
    timestamp: &'a str,
    command_ts: &'a str,
    src_ip: Option<&'a str>,
    #[serde(flatten)]
    result: &'a T,
}

#[derive(Serialize)]
struct FullEntry<'a> {
    timestamp: &'a str,
    command_ts: &'a str,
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

    let summary = SummaryEntry { timestamp: &timestamp, command_ts: &cmd.ts, src_ip, result: &result };
    append_lines(&paths.intent_summary(), [serde_json::to_string(&summary)?])?;
    let full = FullEntry {
        timestamp: &timestamp,
        command_ts: &cmd.ts,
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
