//! Tails the clean command log and writes intent predictions as JSONL.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

use anyhow::{Context, Result};
use blackspider_agent::classifier::IntentClassifier;
use blackspider_agent::config::Paths;
use blackspider_agent::embedding::EmbeddingModel;
use blackspider_agent::intent::IntentService;
use blackspider_agent::mitre::MitreData;
use blackspider_agent::tail::Tailer;
use blackspider_agent::transition::TransitionModel;
use serde::Serialize;

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const SESSION_ID: &str = "live_session";

#[derive(Serialize)]
struct SummaryEntry<'a, T: Serialize> {
    timestamp: &'a str,
    #[serde(flatten)]
    result: &'a T,
}

#[derive(Serialize)]
struct FullEntry<'a> {
    timestamp: &'a str,
    session_id: &'a str,
    input_command: &'a str,
    predicted_tactic_id: &'a str,
    confidence: f64,
    all_tactic_probabilities: &'a indexmap::IndexMap<String, f64>,
}

fn append_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?
        .write_all(line.as_bytes())?;
    Ok(())
}

fn main() -> Result<()> {
    let paths = Paths::from_env();

    println!("Loading MITRE dataset...");
    let mitre = MitreData::load(&paths.mitre_bundle)?;
    println!("Total Tactics: {}", mitre.tactics.len());
    println!("Total Linux Techniques: {}", mitre.techniques.len());

    let embedder = EmbeddingModel::load(&paths.embedding_model_dir)?;
    let classifier = IntentClassifier::load(&paths.classifier)?;
    let transitions = TransitionModel::load(&paths.transition_matrix)?;
    let mut service = IntentService::new(mitre, embedder, classifier, transitions);

    let input = paths.clean_commands();
    std::fs::create_dir_all(&paths.output_dir)?;
    OpenOptions::new().create(true).append(true).open(&input)?;

    println!("\nIntent AI File Listener Started");
    println!("Watching: {}", input.display());
    println!("{}", "-".repeat(50));

    let mut tail = Tailer::new(&input);
    loop {
        for line in tail.read_new_lines()? {
            let command = line.trim();
            if command.is_empty() {
                continue;
            }
            // Naive UTC ISO-8601 with microseconds, e.g. 2026-11-28T10:15:02.418233.
            let timestamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6f").to_string();

            let result = match service.analyze_command(SESSION_ID, command) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[{timestamp}] {command} → analysis failed: {e:#}");
                    continue;
                }
            };

            println!(
                "[{timestamp}] {command} → {} (conf={})",
                result.predicted_tactic_id, result.confidence
            );

            append_json(&paths.intent_summary(), &SummaryEntry { timestamp: &timestamp, result: &result })?;
            append_json(
                &paths.intent_full(),
                &FullEntry {
                    timestamp: &timestamp,
                    session_id: SESSION_ID,
                    input_command: command,
                    predicted_tactic_id: &result.predicted_tactic_id,
                    confidence: result.confidence,
                    all_tactic_probabilities: &result.all_tactic_probabilities,
                },
            )?;
        }
        sleep(POLL_INTERVAL);
    }
}
