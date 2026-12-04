//! Minimal, access-controlled local analyst investigation interface.
//!
//! Defines the versioned investigation API schema (`ANALYST_API_SCHEMA_VERSION = 1`)
//! over BlackSpider's cleaned telemetry outputs (`auth_events.jsonl`,
//! `command_telemetry.jsonl`, `clean_events.jsonl`, `clean_syscalls.jsonl`,
//! `network_attempts.jsonl`, `detections.jsonl`, `intent_output_log.jsonl`),
//! enforces loopback-by-default binding and constant-time bearer auth, and serves
//! a zero-dependency vanilla HTML/JS console (`analyst_ui.html`).

use std::collections::hash_map::RandomState;
use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};

use crate::auth::{AUTH_SCHEMA_VERSION, AuthEvent, AuthResult};
use crate::cleaner::{NETWORK_SCHEMA_VERSION, NetworkAttempt, NetworkOutcome, parse_pid_ts_and_rest};
use crate::detect::{
    AttributionSpecificity, ConfidenceTier, DETECTION_SCHEMA_VERSION, DetectionRecord, Severity,
};
use crate::events::{
    CleanCommand, CommandLifecycleRecord, EVENT_SCHEMA_VERSION, TRACE_SCHEMA_VERSION,
    TraceEnvelope, TraceStatus, now_rfc3339,
};
use crate::mitre::{PINNED_MITRE_VERSION, TechniqueSummary};
use crate::transition::NextTactic;

pub const ANALYST_API_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_ANALYST_BIND: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8787);
const MIN_REMOTE_TOKEN_LEN: usize = 24;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_TRACE_SLICE_LINES: usize = 500;
const MAX_RAW_SLICE_LINES: usize = 200;

const ANALYST_UI_HTML: &str = include_str!("analyst_ui.html");

const FIXTURE_AUTH: &str = include_str!("../fixtures/analyst_sample/auth_events.jsonl");
const FIXTURE_CLEAN_EVENTS: &str = include_str!("../fixtures/analyst_sample/clean_events.jsonl");
const FIXTURE_CMD_TELEMETRY: &str =
    include_str!("../fixtures/analyst_sample/command_telemetry.jsonl");
const FIXTURE_SYSCALLS: &str = include_str!("../fixtures/analyst_sample/clean_syscalls.jsonl");
const FIXTURE_NETWORK: &str = include_str!("../fixtures/analyst_sample/network_attempts.jsonl");
const FIXTURE_DETECTIONS: &str = include_str!("../fixtures/analyst_sample/detections.jsonl");
const FIXTURE_INTENT: &str = include_str!("../fixtures/analyst_sample/intent_output_log.jsonl");

// ------------------------------------------------------------------ schema v1

/// Describes API and underlying event stream schema versions (`GET /api/v1/schema`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalystSchemaInfo {
    pub api_schema_version: u32,
    pub auth_schema_version: u32,
    pub event_schema_version: u32,
    pub trace_schema_version: u32,
    pub network_schema_version: u32,
    pub detection_schema_version: u32,
    pub mitre_data_version: String,
    pub dataset_label: String,
    pub raw_logs_enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationSummary {
    pub total_sessions: usize,
    pub total_auth_events: usize,
    pub auth_failures: usize,
    pub auth_successes: usize,
    pub total_commands: usize,
    pub decoded_commands: usize,
    pub total_network_attempts: usize,
    pub total_detections: usize,
    pub counts_by_severity: SeverityCounts,
    pub skipped_malformed_lines: usize,
}

/// Extracted `execve` / file / network line reference within a traced command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEvidenceRef {
    pub line_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub kind: String,
    pub summary: String,
}

/// Optional non-authoritative ML context loaded from `intent_output_log.jsonl`
/// and (when present) `intent_full_output.jsonl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntentHint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(default)]
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_tactic: Option<String>,
    #[serde(default)]
    pub predicted_tactic_id: String,
    #[serde(default)]
    pub predicted_tactic_name: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub likely_next_tactics: Vec<NextTactic>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub possible_techniques: Vec<TechniqueSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_progression: Vec<String>,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub all_tactic_probabilities: IndexMap<String, f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandEntry {
    pub command_id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    pub ts: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_ts: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_command: Option<String>,
    pub normalized_command: String,
    pub was_decoded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub trace_status: TraceStatus,
    pub trace_bytes: u64,
    pub trace_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_ref: Option<String>,
    pub process_refs: Vec<ProcessEvidenceRef>,
    pub network_attempt_count: usize,
    pub related_detection_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_hint: Option<IntentHint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedEvidence {
    pub event_id: String,
    /// `auth_event`, `command`, `syscall_line`, `network_attempt`, or `evidence_ref`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionView {
    pub schema_version: u32,
    pub ts: String,
    pub detection_id: String,
    pub rule_id: String,
    pub rule_version: String,
    pub mitre_data_version: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: f64,
    pub confidence_tier: ConfidenceTier,
    pub confidence_rationale: String,
    pub supporting_event_ids: Vec<String>,
    pub resolved_evidence: Vec<ResolvedEvidence>,
    pub tactic_ids: Vec<String>,
    pub technique_ids: Vec<String>,
    pub attribution_specificity: AttributionSpecificity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub campaign_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceIpSummary {
    pub src_ip: String,
    pub first_seen: String,
    pub last_seen: String,
    pub auth_failures: usize,
    pub auth_successes: usize,
    pub attempted_usernames: Vec<String>,
    pub session_ids: Vec<String>,
    pub command_count: usize,
    pub network_attempt_count: usize,
    pub detection_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<Severity>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthCampaignSummary {
    pub src_ip: String,
    pub campaign_key: String,
    pub first_seen: String,
    pub last_seen: String,
    pub total_attempts: usize,
    pub failed_attempts: usize,
    pub successful_logins: usize,
    pub invalid_user_attempts: usize,
    pub distinct_usernames: Vec<String>,
    pub auth_methods: Vec<String>,
    pub compromised_sessions: Vec<String>,
    pub auth_event_ids: Vec<String>,
    pub detection_ids: Vec<String>,
    pub events: Vec<AuthEvent>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionTimelineItem {
    pub ts: String,
    /// `auth`, `command`, `network`, or `detection`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<NetworkOutcome>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionOverview {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    pub command_count: usize,
    pub decoded_command_count: usize,
    pub network_attempt_count: usize,
    pub detection_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<Severity>,
    pub timeline: Vec<SessionTimelineItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AnalystFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalystSnapshot {
    pub schema_version: u32,
    pub generated_at: String,
    pub dataset_label: String,
    pub applied_filters: AnalystFilter,
    pub summary: InvestigationSummary,
    pub available_sessions: Vec<String>,
    pub available_ips: Vec<String>,
    pub source_ips: Vec<SourceIpSummary>,
    pub auth_campaigns: Vec<AuthCampaignSummary>,
    pub sessions: Vec<SessionOverview>,
    pub commands: Vec<CommandEntry>,
    pub network_attempts: Vec<NetworkAttempt>,
    pub detections: Vec<DetectionView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_status: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceLineEntry {
    pub line_number: usize,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceSliceResponse {
    pub schema_version: u32,
    pub command_id: String,
    pub session_id: String,
    pub trace_status: TraceStatus,
    pub trace_bytes: u64,
    pub trace_truncated: bool,
    pub lines_returned: usize,
    pub lines: Vec<TraceLineEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSliceResponse {
    pub schema_version: u32,
    pub stream: String,
    pub lines_returned: usize,
    pub truncated_to_tail: bool,
    pub lines: Vec<String>,
}

/// Versioned JSON investigation export payload (`GET /api/v1/export.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnalystExportBundle {
    pub export_schema_version: u32,
    pub exported_at: String,
    pub schema_info: AnalystSchemaInfo,
    pub snapshot: AnalystSnapshot,
}

// ------------------------------------------------------------ config & auth

#[derive(Debug, Clone)]
pub struct AnalystConfig {
    pub bind: SocketAddr,
    pub allow_remote: bool,
    pub token: String,
    pub token_was_explicit: bool,
    pub allow_raw_logs: bool,
    pub raw_log_dir: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub use_fixture: bool,
}

impl AnalystConfig {
    /// Builds safe defaults: binds loopback (`127.0.0.1:8787`), disables remote access
    /// and raw logs, and prepares either an explicit token or a 256-bit ephemeral secret.
    pub fn from_env(output_dir: PathBuf, raw_log_dir: Option<PathBuf>) -> Result<Self> {
        let bind_raw = std::env::var("BLACKSPIDER_ANALYST_BIND")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_ANALYST_BIND.to_string());
        let bind: SocketAddr = bind_raw
            .parse()
            .with_context(|| format!("invalid BLACKSPIDER_ANALYST_BIND {bind_raw:?}"))?;
        let allow_remote = env_truthy("BLACKSPIDER_ANALYST_ALLOW_REMOTE");
        let allow_raw_logs = env_truthy("BLACKSPIDER_ANALYST_ALLOW_RAW");

        let (token, token_was_explicit) = load_analyst_token_from_env()?;

        Ok(Self {
            bind,
            allow_remote,
            token,
            token_was_explicit,
            allow_raw_logs,
            raw_log_dir,
            output_dir,
            use_fixture: false,
        })
    }

    /// Refuses unsafe bindings or missing remote access controls before opening a socket.
    pub fn validate(&self) -> Result<()> {
        if self.token.trim().is_empty() {
            bail!("analyst bearer token must not be empty");
        }
        if !self.bind.ip().is_loopback() {
            if !self.allow_remote {
                bail!(
                    "refusing to bind analyst interface to non-loopback address {}; pass --allow-remote (or set BLACKSPIDER_ANALYST_ALLOW_REMOTE=1) with an explicit >= {MIN_REMOTE_TOKEN_LEN}-char bearer token",
                    self.bind
                );
            }
            if !self.token_was_explicit || self.token.len() < MIN_REMOTE_TOKEN_LEN {
                bail!(
                    "remote analyst bind {} requires an explicit BLACKSPIDER_ANALYST_TOKEN / --token-file of at least {MIN_REMOTE_TOKEN_LEN} characters",
                    self.bind
                );
            }
        }
        if self.allow_raw_logs && self.raw_log_dir.is_none() {
            bail!("--allow-raw-logs requires raw log directory configuration");
        }
        Ok(())
    }
}

fn env_truthy(var: &str) -> bool {
    std::env::var(var)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn load_analyst_token_from_env() -> Result<(String, bool)> {
    if let Ok(path) = std::env::var("BLACKSPIDER_ANALYST_TOKEN_FILE")
        && !path.trim().is_empty()
    {
        let raw = fs::read_to_string(path.trim())
            .with_context(|| format!("reading BLACKSPIDER_ANALYST_TOKEN_FILE {path:?}"))?;
        let tok = raw.trim().to_owned();
        if tok.is_empty() {
            bail!("BLACKSPIDER_ANALYST_TOKEN_FILE is empty");
        }
        return Ok((tok, true));
    }
    if let Ok(tok) = std::env::var("BLACKSPIDER_ANALYST_TOKEN")
        && !tok.trim().is_empty()
    {
        return Ok((tok.trim().to_owned(), true));
    }
    Ok((generate_ephemeral_token(), false))
}

/// Generates a 256-bit (64 hex char) token from `/dev/urandom` or OS-seeded `RandomState`.
pub fn generate_ephemeral_token() -> String {
    let mut bytes = [0u8; 32];
    if File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok()
    {
        return bytes.iter().map(|b| format!("{b:02x}")).collect();
    }
    // Cross-platform fallback seeded via Rust's OS CSPRNG `RandomState`.
    let mut out = String::with_capacity(64);
    for i in 0..4u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(i);
        h.write_u32(std::process::id());
        h.write_u128(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        );
        let a = h.finish();
        out.push_str(&format!("{a:016x}"));
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..max_len {
        let av = *a.get(i).unwrap_or(&0);
        let bv = *b.get(i).unwrap_or(&0);
        diff |= av ^ bv;
    }
    diff == 0
}

// ------------------------------------------------------------------ dataset

#[derive(Debug, Default)]
pub struct TelemetryDataset {
    pub label: String,
    pub auth_events: Vec<AuthEvent>,
    pub clean_commands: Vec<CleanCommand>,
    pub lifecycles: Vec<CommandLifecycleRecord>,
    pub traces: Vec<TraceEnvelope>,
    pub network_attempts: Vec<NetworkAttempt>,
    pub detections: Vec<DetectionRecord>,
    pub intent_hints: Vec<IntentHint>,
    pub storage_status: Option<serde_json::Value>,
    pub skipped_malformed_lines: usize,
}

impl TelemetryDataset {
    /// Loads the embedded correlated investigation fixture (`blackspider analyst --fixture`).
    pub fn from_embedded_fixture() -> Result<Self> {
        let mut ds = Self {
            label: "fixture".to_owned(),
            ..Self::default()
        };
        ds.ingest_strs(
            FIXTURE_AUTH,
            FIXTURE_CLEAN_EVENTS,
            FIXTURE_CMD_TELEMETRY,
            FIXTURE_SYSCALLS,
            FIXTURE_NETWORK,
            FIXTURE_DETECTIONS,
            FIXTURE_INTENT,
        );
        Ok(ds)
    }

    /// Reads agent-cleaned JSONL streams safely from `output_dir` (refuses symlinks).
    pub fn from_output_dir(output_dir: &Path) -> Result<Self> {
        let auth_s = read_optional_jsonl(output_dir.join("auth_events.jsonl"))?;
        let clean_s = read_optional_jsonl(output_dir.join("clean_events.jsonl"))?;
        let lc_s = read_optional_jsonl(output_dir.join("command_telemetry.jsonl"))?;
        let trace_s = read_optional_jsonl(output_dir.join("clean_syscalls.jsonl"))?;
        let net_s = read_optional_jsonl(output_dir.join("network_attempts.jsonl"))?;
        let det_s = read_optional_jsonl(output_dir.join("detections.jsonl"))?;
        let intent_s = read_optional_jsonl(output_dir.join("intent_output_log.jsonl"))?;
        let intent_full_s = read_optional_jsonl(output_dir.join("intent_full_output.jsonl"))?;
        let storage_s = read_optional_jsonl(output_dir.join("storage_status.json"))?;

        let mut ds = Self {
            label: format!("live:{}", output_dir.display()),
            ..Self::default()
        };
        ds.ingest_strs(&auth_s, &clean_s, &lc_s, &trace_s, &net_s, &det_s, &intent_s);
        ds.merge_intent_full(&intent_full_s);
        if !storage_s.trim().is_empty() {
            ds.storage_status = serde_json::from_str(&storage_s).ok();
        }
        Ok(ds)
    }

    fn merge_intent_full(&mut self, intent_full_s: &str) {
        #[derive(Deserialize)]
        struct FullRow {
            #[serde(default)]
            command_id: Option<String>,
            #[serde(default)]
            all_tactic_probabilities: IndexMap<String, f64>,
        }
        let rows: Vec<FullRow> = parse_jsonl_resilient(intent_full_s, &mut self.skipped_malformed_lines);
        if rows.is_empty() {
            return;
        }
        let mut by_cmd: IndexMap<String, IndexMap<String, f64>> = IndexMap::new();
        for row in rows {
            if let Some(cid) = row.command_id
                && !row.all_tactic_probabilities.is_empty()
            {
                by_cmd.insert(cid, row.all_tactic_probabilities);
            }
        }
        for hint in &mut self.intent_hints {
            if let Some(cid) = hint.command_id.as_deref()
                && let Some(probs) = by_cmd.get(cid)
            {
                hint.all_tactic_probabilities = probs.clone();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_strs(
        &mut self,
        auth_s: &str,
        clean_s: &str,
        lc_s: &str,
        trace_s: &str,
        net_s: &str,
        det_s: &str,
        intent_s: &str,
    ) {
        self.auth_events = parse_jsonl_resilient(auth_s, &mut self.skipped_malformed_lines);
        self.clean_commands = parse_jsonl_resilient(clean_s, &mut self.skipped_malformed_lines);
        self.lifecycles = parse_jsonl_resilient(lc_s, &mut self.skipped_malformed_lines);
        self.traces = parse_jsonl_resilient(trace_s, &mut self.skipped_malformed_lines);
        self.network_attempts = parse_jsonl_resilient(net_s, &mut self.skipped_malformed_lines);
        self.detections = parse_jsonl_resilient(det_s, &mut self.skipped_malformed_lines);
        self.intent_hints = parse_jsonl_resilient(intent_s, &mut self.skipped_malformed_lines);
    }

    /// Projects correlated, filtered investigation snapshot (`GET /api/v1/snapshot`).
    pub fn snapshot(&self, filter: &AnalystFilter) -> AnalystSnapshot {
        // Index traces, network attempts, ML hints, auth events, lifecycles, and clean cmds.
        let mut traces_by_cmd: IndexMap<&str, Vec<&TraceEnvelope>> = IndexMap::new();
        for env in &self.traces {
            traces_by_cmd.entry(env.command_id.as_str()).or_default().push(env);
        }

        let mut nets_by_cmd: IndexMap<&str, Vec<&NetworkAttempt>> = IndexMap::new();
        for n in &self.network_attempts {
            if let Some(cid) = n.command_id.as_deref() {
                nets_by_cmd.entry(cid).or_default().push(n);
            }
        }

        let mut intent_by_cmd: IndexMap<&str, IntentHint> = IndexMap::new();
        for hint in &self.intent_hints {
            if let Some(cid) = hint.command_id.as_deref() {
                intent_by_cmd.insert(cid, hint.clone());
            }
        }

        let mut auth_by_id: IndexMap<&str, &AuthEvent> = IndexMap::new();
        for a in &self.auth_events {
            auth_by_id.insert(a.event_id.as_str(), a);
        }

        let mut lc_by_cmd: IndexMap<&str, &CommandLifecycleRecord> = IndexMap::new();
        for lc in &self.lifecycles {
            lc_by_cmd.insert(lc.command_id.as_str(), lc);
        }

        let mut clean_by_cmd: IndexMap<&str, &CleanCommand> = IndexMap::new();
        for cc in &self.clean_commands {
            if let Some(cid) = cc.command_id.as_deref() {
                clean_by_cmd.insert(cid, cc);
            }
        }

        // Resolve all detections against underlying records before filtering so every
        // displayed detection retains complete provenance.
        let all_det_views: Vec<DetectionView> = self
            .detections
            .iter()
            .map(|d| DetectionView {
                schema_version: d.schema_version,
                ts: d.ts.clone(),
                detection_id: d.detection_id.clone(),
                rule_id: d.rule_id.clone(),
                rule_version: d.rule_version.clone(),
                mitre_data_version: d.mitre_data_version.clone(),
                title: d.title.clone(),
                severity: d.severity,
                confidence: d.confidence,
                confidence_tier: d.confidence_tier,
                confidence_rationale: d.confidence_rationale.clone(),
                supporting_event_ids: d.supporting_event_ids.clone(),
                resolved_evidence: resolve_detection_evidence(
                    d,
                    &auth_by_id,
                    &lc_by_cmd,
                    &clean_by_cmd,
                    &traces_by_cmd,
                    &nets_by_cmd,
                ),
                tactic_ids: d.tactic_ids.clone(),
                technique_ids: d.technique_ids.clone(),
                attribution_specificity: d.attribution_specificity,
                session_id: d.session_id.clone(),
                campaign_key: d.campaign_key.clone(),
                src_ip: d.src_ip.clone(),
            })
            .collect();

        // Available filter values across unfiltered dataset.
        let mut available_sessions_set: IndexSet<String> = IndexSet::new();
        let mut available_ips_set: IndexSet<String> = IndexSet::new();
        for a in &self.auth_events {
            if let Some(ip) = a.src_ip.as_deref().filter(|s| !s.is_empty()) {
                available_ips_set.insert(ip.to_owned());
            }
            if let Some(sid) = a.session_id.as_deref().filter(|s| !s.is_empty()) {
                available_sessions_set.insert(sid.to_owned());
            }
        }
        for cc in &self.clean_commands {
            if !cc.session.is_empty() {
                available_sessions_set.insert(cc.session.clone());
            }
            if let Some(ip) = cc.src_ip.as_deref().filter(|s| !s.is_empty()) {
                available_ips_set.insert(ip.to_owned());
            }
        }
        for lc in &self.lifecycles {
            if !lc.session_id.is_empty() {
                available_sessions_set.insert(lc.session_id.clone());
            }
            if let Some(ip) = lc.src_ip.as_deref().filter(|s| !s.is_empty()) {
                available_ips_set.insert(ip.to_owned());
            }
        }

        // Filter detections by severity, session, src_ip, and text query.
        let q_lower = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let filtered_detections: Vec<DetectionView> = all_det_views
            .into_iter()
            .filter(|d| detection_matches(d, filter, q_lower.as_deref()))
            .collect();

        let severity_active = filter.min_severity.is_some() || filter.exact_severity.is_some();
        let matching_det_sessions: IndexSet<&str> = filtered_detections
            .iter()
            .filter_map(|d| d.session_id.as_deref())
            .collect();
        let matching_det_ips: IndexSet<&str> = filtered_detections
            .iter()
            .filter_map(|d| d.src_ip.as_deref())
            .collect();

        // Build unified CommandEntry list.
        let mut all_cmd_ids: IndexSet<&str> = IndexSet::new();
        for lc in &self.lifecycles {
            all_cmd_ids.insert(lc.command_id.as_str());
        }
        for cc in &self.clean_commands {
            if let Some(cid) = cc.command_id.as_deref() {
                all_cmd_ids.insert(cid);
            }
        }

        let mut dets_by_cmd: IndexMap<&str, Vec<String>> = IndexMap::new();
        for d in &filtered_detections {
            for ev in &d.resolved_evidence {
                if let Some(cid) = ev.command_id.as_deref() {
                    dets_by_cmd
                        .entry(cid)
                        .or_default()
                        .push(d.detection_id.clone());
                }
            }
        }

        let mut commands = Vec::new();
        for cid in all_cmd_ids {
            let lc = lc_by_cmd.get(cid).copied();
            let cc = clean_by_cmd.get(cid).copied();
            let session_id = lc
                .map(|l| l.session_id.clone())
                .or_else(|| cc.map(|c| c.session.clone()))
                .unwrap_or_default();
            let src_ip = lc
                .and_then(|l| l.src_ip.clone())
                .or_else(|| cc.and_then(|c| c.src_ip.clone()));
            let typed = lc
                .and_then(|l| l.typed_command.clone())
                .or_else(|| cc.and_then(|c| c.raw.clone()))
                .or_else(|| cc.map(|c| c.cmd.clone()));
            let normalized = lc
                .and_then(|l| l.normalized_command.clone())
                .or_else(|| cc.map(|c| c.cmd.clone()))
                .unwrap_or_default();
            let was_decoded = typed.as_deref().is_some_and(|t| t != normalized);
            let ts = lc
                .map(|l| l.start_ts.clone())
                .or_else(|| cc.map(|c| c.ts.clone()))
                .unwrap_or_default();
            let cwd = lc
                .and_then(|l| l.cwd.clone())
                .or_else(|| cc.and_then(|c| c.cwd.clone()));
            let envs = traces_by_cmd.get(cid).map(Vec::as_slice).unwrap_or(&[]);
            let process_refs = extract_process_evidence_refs(envs);
            let net_count = nets_by_cmd.get(cid).map_or(0, Vec::len);
            let mut rel_dets = dets_by_cmd.get(cid).cloned().unwrap_or_default();
            rel_dets.sort();
            rel_dets.dedup();

            let entry = CommandEntry {
                command_id: cid.to_owned(),
                session_id,
                src_ip,
                ts,
                end_ts: lc.map(|l| l.end_ts.clone()),
                duration_ms: lc.map(|l| l.duration_ms),
                cwd,
                typed_command: typed,
                normalized_command: normalized,
                was_decoded,
                exit_code: lc.and_then(|l| l.exit_code),
                trace_status: lc.map_or(TraceStatus::Empty, |l| l.trace_status),
                trace_bytes: lc.map_or(0, |l| l.trace_bytes),
                trace_truncated: lc.is_some_and(|l| l.trace_truncated),
                trace_ref: lc.and_then(|l| l.trace_ref.clone()),
                process_refs,
                network_attempt_count: net_count,
                related_detection_ids: rel_dets,
                ml_hint: intent_by_cmd.get(cid).cloned(),
            };

            if command_matches(
                &entry,
                filter,
                q_lower.as_deref(),
                severity_active,
                &matching_det_sessions,
            ) {
                commands.push(entry);
            }
        }
        commands.sort_by(|a, b| a.ts.cmp(&b.ts));

        // Filter network attempts.
        let filtered_network: Vec<NetworkAttempt> = self
            .network_attempts
            .iter()
            .filter(|n| {
                if let Some(sid_f) = filter.session_id.as_deref()
                    && n.session_id.as_deref() != Some(sid_f)
                {
                    return false;
                }
                if severity_active
                    && let Some(sid) = n.session_id.as_deref()
                    && !matching_det_sessions.contains(sid)
                {
                    return false;
                }
                if severity_active && n.session_id.is_none() {
                    return false;
                }
                if let Some(ip_f) = filter.src_ip.as_deref() {
                    let match_cmd = n
                        .command_id
                        .as_deref()
                        .and_then(|cid| commands.iter().find(|c| c.command_id == cid))
                        .is_some_and(|c| c.src_ip.as_deref() == Some(ip_f));
                    let match_sess = n.session_id.as_deref().is_some_and(|sid| {
                        self.auth_events.iter().any(|a| {
                            a.session_id.as_deref() == Some(sid)
                                && a.src_ip.as_deref() == Some(ip_f)
                        })
                    });
                    if !match_cmd && !match_sess && n.dst_ip != ip_f {
                        return false;
                    }
                }
                if let Some(q) = q_lower.as_deref() {
                    let hay = format!(
                        "{} {} {} {} {} {:?}",
                        n.dst_ip,
                        n.dst_host.as_deref().unwrap_or(""),
                        n.dns_query.as_deref().unwrap_or(""),
                        n.process.as_deref().unwrap_or(""),
                        n.protocol,
                        n.outcome
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(q) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        // Build SessionOverview timelines.
        let sessions = build_session_overviews(
            &available_sessions_set,
            &self.auth_events,
            &commands,
            &filtered_network,
            &filtered_detections,
            filter,
            severity_active,
            &matching_det_sessions,
        );

        // Build AuthCampaignSummary per source IP.
        let auth_campaigns = build_auth_campaigns(
            &self.auth_events,
            &filtered_detections,
            filter,
            severity_active,
            &matching_det_ips,
            q_lower.as_deref(),
        );

        // Build SourceIpSummary across all streams.
        let source_ips = build_source_ips(
            &available_ips_set,
            &self.auth_events,
            &sessions,
            &commands,
            &filtered_network,
            &filtered_detections,
            filter,
            severity_active,
            &matching_det_ips,
            q_lower.as_deref(),
        );

        let mut sev_counts = SeverityCounts::default();
        for d in &filtered_detections {
            match d.severity {
                Severity::Critical => sev_counts.critical += 1,
                Severity::High => sev_counts.high += 1,
                Severity::Medium => sev_counts.medium += 1,
                Severity::Low => sev_counts.low += 1,
            }
        }

        let auth_failures = auth_campaigns.iter().map(|c| c.failed_attempts).sum();
        let auth_successes = auth_campaigns.iter().map(|c| c.successful_logins).sum();
        let total_auth_events = auth_campaigns.iter().map(|c| c.total_attempts).sum();
        let decoded_commands = commands.iter().filter(|c| c.was_decoded).count();

        AnalystSnapshot {
            schema_version: ANALYST_API_SCHEMA_VERSION,
            generated_at: now_rfc3339(),
            dataset_label: self.label.clone(),
            applied_filters: filter.clone(),
            summary: InvestigationSummary {
                total_sessions: sessions.len(),
                total_auth_events,
                auth_failures,
                auth_successes,
                total_commands: commands.len(),
                decoded_commands,
                total_network_attempts: filtered_network.len(),
                total_detections: filtered_detections.len(),
                counts_by_severity: sev_counts,
                skipped_malformed_lines: self.skipped_malformed_lines,
            },
            available_sessions: available_sessions_set.into_iter().collect(),
            available_ips: available_ips_set.into_iter().collect(),
            source_ips,
            auth_campaigns,
            sessions,
            commands,
            network_attempts: filtered_network,
            detections: filtered_detections,
            storage_status: self.storage_status.clone(),
        }
    }

    /// Returns bounded syscall trace lines for an authenticated `command_id` lookup.
    pub fn trace_slice(&self, command_id: &str) -> Option<TraceSliceResponse> {
        let envs: Vec<&TraceEnvelope> = self
            .traces
            .iter()
            .filter(|e| e.command_id == command_id)
            .collect();
        if envs.is_empty() {
            return None;
        }
        let first = envs[0];
        let mut lines = Vec::new();
        let mut line_num = 0usize;
        for env in &envs {
            for raw_line in &env.lines {
                line_num += 1;
                if lines.len() >= MAX_TRACE_SLICE_LINES {
                    break;
                }
                lines.push(TraceLineEntry {
                    line_number: line_num,
                    text: raw_line.clone(),
                });
            }
        }
        Some(TraceSliceResponse {
            schema_version: ANALYST_API_SCHEMA_VERSION,
            command_id: command_id.to_owned(),
            session_id: first.session_id.clone(),
            trace_status: envs.last().map_or(first.trace_status, |e| e.trace_status),
            trace_bytes: envs.last().map_or(first.trace_bytes, |e| e.trace_bytes),
            trace_truncated: envs.iter().any(|e| e.trace_truncated)
                || line_num > MAX_TRACE_SLICE_LINES,
            lines_returned: lines.len(),
            lines,
        })
    }
}

fn read_optional_jsonl(path: PathBuf) -> Result<String> {
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                bail!("refusing to read symlink or non-file {}", path.display());
            }
            fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("stat {}", path.display())),
    }
}

fn parse_jsonl_resilient<T: serde::de::DeserializeOwned>(
    text: &str,
    skipped: &mut usize,
) -> Vec<T> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<T>(line) {
            Ok(item) => out.push(item),
            Err(_) => *skipped += 1,
        }
    }
    out
}

fn extract_process_evidence_refs(envs: &[&TraceEnvelope]) -> Vec<ProcessEvidenceRef> {
    let mut refs = Vec::new();
    let mut skipped_outer_wrapper = false;

    for env in envs {
        for (idx, line) in env.lines.iter().enumerate() {
            let (pid, _, call) = parse_pid_ts_and_rest(line);
            let line_ref = format!("clean_syscalls.jsonl#{}#L{}", env.command_id, idx + 1);

            if let Some(after_exec) = call.strip_prefix("execve(")
                && let Some(exe) = first_quoted(after_exec)
            {
                let args = after_exec
                    .split_once('[')
                    .and_then(|(_, r)| r.split_once(']'))
                    .map(|(inside, _)| inside)
                    .unwrap_or("");
                if !skipped_outer_wrapper && exe.ends_with("/bash") && args.contains("\"-c\"") {
                    skipped_outer_wrapper = true;
                    continue;
                }
                refs.push(ProcessEvidenceRef {
                    line_ref,
                    pid,
                    kind: "execve".into(),
                    summary: format!("{exe} [{args}]"),
                });
                continue;
            }
            if let Some(after_open) = call.strip_prefix("openat(").or_else(|| call.strip_prefix("open("))
                && let Some(path) = first_quoted(after_open)
                && (path.contains("shadow")
                    || path.contains("passwd")
                    || path.contains("authorized_keys")
                    || path.contains("/etc/cron")
                    || path.contains("/etc/systemd")
                    || path.ends_with(".env")
                    || path.contains("/.ssh/"))
            {
                refs.push(ProcessEvidenceRef {
                    line_ref,
                    pid,
                    kind: "file_open".into(),
                    summary: format!("open {path}"),
                });
            }
        }
    }
    refs.truncate(16);
    refs
}

fn first_quoted(s: &str) -> Option<&str> {
    let q1 = s.find('"')? + 1;
    let rest = &s[q1..];
    let q2 = rest.find('"')?;
    Some(&rest[..q2])
}

fn resolve_detection_evidence(
    d: &DetectionRecord,
    auth_by_id: &IndexMap<&str, &AuthEvent>,
    lc_by_cmd: &IndexMap<&str, &CommandLifecycleRecord>,
    clean_by_cmd: &IndexMap<&str, &CleanCommand>,
    traces_by_cmd: &IndexMap<&str, Vec<&TraceEnvelope>>,
    nets_by_cmd: &IndexMap<&str, Vec<&NetworkAttempt>>,
) -> Vec<ResolvedEvidence> {
    let mut out = Vec::with_capacity(d.supporting_event_ids.len());
    for id in &d.supporting_event_ids {
        // 1. Syscall line reference: `clean_syscalls.jsonl#<cid>#L<line>`.
        if let Some((prefix, line_part)) = id.rsplit_once("#L")
            && let Some((_, cid)) = prefix.rsplit_once('#')
            && let Ok(target_line) = line_part.parse::<usize>()
        {
            let mut matched_text = None;
            let mut matched_ts = None;
            let mut matched_sess = d.session_id.clone();
            if let Some(envs) = traces_by_cmd.get(cid) {
                let mut cur = 0usize;
                for env in envs {
                    for l in &env.lines {
                        cur += 1;
                        if cur == target_line {
                            matched_text = Some(l.clone());
                            matched_ts = Some(env.ts.clone());
                            matched_sess = Some(env.session_id.clone());
                            break;
                        }
                    }
                }
            }
            out.push(ResolvedEvidence {
                event_id: id.clone(),
                kind: "syscall_line".into(),
                session_id: matched_sess,
                command_id: Some(cid.to_owned()),
                ts: matched_ts,
                detail: matched_text.unwrap_or_else(|| format!("trace ref {id}")),
            });
            continue;
        }

        // 2. Auth event ID.
        if let Some(auth) = auth_by_id.get(id.as_str()) {
            out.push(ResolvedEvidence {
                event_id: id.clone(),
                kind: "auth_event".into(),
                session_id: auth.session_id.clone().or_else(|| d.session_id.clone()),
                command_id: None,
                ts: Some(auth.ts.clone()),
                detail: format!(
                    "auth={:?} user={} src={} method={}",
                    auth.auth_result,
                    auth.username.as_deref().unwrap_or("?"),
                    auth.src_ip.as_deref().unwrap_or("?"),
                    auth.auth_method.as_deref().unwrap_or("?")
                ),
            });
            continue;
        }

        // 3. Command ID (resolved against lifecycle, clean command, and network attempts).
        if let Some(lc) = lc_by_cmd.get(id.as_str()) {
            let mut detail = format!(
                "cmd={:?} (cwd={}, exit={:?}, trace={:?})",
                lc.normalized_command.as_deref().or(lc.typed_command.as_deref()).unwrap_or(""),
                lc.cwd.as_deref().unwrap_or("?"),
                lc.exit_code,
                lc.trace_status
            );
            if let Some(nets) = nets_by_cmd.get(id.as_str())
                && !nets.is_empty()
            {
                let summary_nets: Vec<String> = nets
                    .iter()
                    .take(2)
                    .map(|n| {
                        format!(
                            "{} -> {}:{} ({:?})",
                            n.protocol,
                            n.dst_host.as_deref().unwrap_or(&n.dst_ip),
                            n.dst_port.unwrap_or(0),
                            n.outcome
                        )
                    })
                    .collect();
                detail.push_str(&format!("; net=[{}]", summary_nets.join(", ")));
            }
            out.push(ResolvedEvidence {
                event_id: id.clone(),
                kind: "command".into(),
                session_id: Some(lc.session_id.clone()),
                command_id: Some(id.clone()),
                ts: Some(lc.start_ts.clone()),
                detail,
            });
            continue;
        }
        if let Some(cc) = clean_by_cmd.get(id.as_str()) {
            out.push(ResolvedEvidence {
                event_id: id.clone(),
                kind: "command".into(),
                session_id: Some(cc.session.clone()),
                command_id: Some(id.clone()),
                ts: Some(cc.ts.clone()),
                detail: format!("cmd={:?} (cwd={})", cc.cmd, cc.cwd.as_deref().unwrap_or("?")),
            });
            continue;
        }

        // 4. Fallback onto detection evidence_summary entry without losing traceability.
        let summary_detail = d
            .evidence_summary
            .iter()
            .find(|e| &e.event_id == id)
            .map_or_else(|| "supporting event reference".into(), |e| e.detail.clone());
        out.push(ResolvedEvidence {
            event_id: id.clone(),
            kind: "evidence_ref".into(),
            session_id: d.session_id.clone(),
            command_id: None,
            ts: Some(d.ts.clone()),
            detail: summary_detail,
        });
    }
    out
}

fn detection_matches(d: &DetectionView, f: &AnalystFilter, q_lower: Option<&str>) -> bool {
    if let Some(min_s) = f.min_severity
        && d.severity < min_s
    {
        return false;
    }
    if let Some(exact_s) = f.exact_severity
        && d.severity != exact_s
    {
        return false;
    }
    if let Some(sid) = f.session_id.as_deref()
        && d.session_id.as_deref() != Some(sid)
    {
        return false;
    }
    if let Some(ip) = f.src_ip.as_deref()
        && d.src_ip.as_deref() != Some(ip)
    {
        return false;
    }
    if let Some(q) = q_lower {
        let hay = format!(
            "{} {} {} {} {} {}",
            d.detection_id,
            d.rule_id,
            d.title,
            d.campaign_key,
            d.tactic_ids.join(" "),
            d.technique_ids.join(" ")
        )
        .to_ascii_lowercase();
        if !hay.contains(q) {
            return false;
        }
    }
    true
}

fn command_matches(
    c: &CommandEntry,
    f: &AnalystFilter,
    q_lower: Option<&str>,
    severity_active: bool,
    matching_det_sessions: &IndexSet<&str>,
) -> bool {
    if let Some(sid) = f.session_id.as_deref()
        && c.session_id != sid
    {
        return false;
    }
    if let Some(ip) = f.src_ip.as_deref()
        && c.src_ip.as_deref() != Some(ip)
    {
        return false;
    }
    if severity_active && !matching_det_sessions.contains(c.session_id.as_str()) {
        return false;
    }
    if let Some(q) = q_lower {
        let hay = format!(
            "{} {} {} {}",
            c.command_id,
            c.normalized_command,
            c.typed_command.as_deref().unwrap_or(""),
            c.cwd.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();
        if !hay.contains(q) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn build_session_overviews(
    session_ids: &IndexSet<String>,
    auth_events: &[AuthEvent],
    commands: &[CommandEntry],
    network_attempts: &[NetworkAttempt],
    detections: &[DetectionView],
    filter: &AnalystFilter,
    severity_active: bool,
    matching_det_sessions: &IndexSet<&str>,
) -> Vec<SessionOverview> {
    let mut out = Vec::new();
    for sid in session_ids {
        if let Some(f_sid) = filter.session_id.as_deref()
            && sid != f_sid
        {
            continue;
        }
        if severity_active && !matching_det_sessions.contains(sid.as_str()) {
            continue;
        }
        let s_auth: Vec<&AuthEvent> = auth_events
            .iter()
            .filter(|a| a.session_id.as_deref() == Some(sid.as_str()))
            .collect();
        let s_cmds: Vec<&CommandEntry> = commands
            .iter()
            .filter(|c| &c.session_id == sid)
            .collect();
        let s_nets: Vec<&NetworkAttempt> = network_attempts
            .iter()
            .filter(|n| n.session_id.as_deref() == Some(sid.as_str()))
            .collect();
        let s_dets: Vec<&DetectionView> = detections
            .iter()
            .filter(|d| d.session_id.as_deref() == Some(sid.as_str()))
            .collect();

        let src_ip = s_auth
            .iter()
            .find_map(|a| a.src_ip.clone())
            .or_else(|| s_cmds.iter().find_map(|c| c.src_ip.clone()))
            .or_else(|| s_dets.iter().find_map(|d| d.src_ip.clone()));
        if let Some(f_ip) = filter.src_ip.as_deref()
            && src_ip.as_deref() != Some(f_ip)
        {
            continue;
        }
        if filter.query.as_ref().is_some_and(|q| !q.trim().is_empty())
            && s_cmds.is_empty()
            && s_nets.is_empty()
            && s_dets.is_empty()
            && !sid.contains(filter.query.as_deref().unwrap_or(""))
        {
            continue;
        }

        let mut timeline = Vec::new();
        for a in &s_auth {
            timeline.push(SessionTimelineItem {
                ts: a.ts.clone(),
                kind: "auth".into(),
                event_id: Some(a.event_id.clone()),
                command_id: None,
                severity: None,
                outcome: None,
                summary: format!(
                    "SSH {:?} user={} via {}",
                    a.auth_result,
                    a.username.as_deref().unwrap_or("?"),
                    a.auth_method.as_deref().unwrap_or("?")
                ),
                detail: a.reason.clone(),
            });
        }
        for c in &s_cmds {
            let refs: Vec<String> = c.process_refs.iter().map(|r| r.summary.clone()).collect();
            let mut detail_parts = Vec::new();
            if c.was_decoded {
                detail_parts.push(format!("typed={}", c.typed_command.as_deref().unwrap_or("")));
            }
            if !refs.is_empty() {
                detail_parts.push(format!("procs=[{}]", refs.join("; ")));
            }
            if let Some(hint) = &c.ml_hint {
                detail_parts.push(format!(
                    "ml_hint={} ({:.2}, non-authoritative)",
                    hint.predicted_tactic_id, hint.confidence
                ));
            }
            timeline.push(SessionTimelineItem {
                ts: c.ts.clone(),
                kind: "command".into(),
                event_id: Some(c.command_id.clone()),
                command_id: Some(c.command_id.clone()),
                severity: None,
                outcome: None,
                summary: format!("$ {}", c.normalized_command),
                detail: (!detail_parts.is_empty()).then(|| detail_parts.join(" | ")),
            });
        }
        for n in &s_nets {
            let target = n
                .dns_query
                .as_deref()
                .map(|q| format!("{q} ({}:{})", n.dst_ip, n.dst_port.unwrap_or(0)))
                .unwrap_or_else(|| format!("{}:{}", n.dst_ip, n.dst_port.unwrap_or(0)));
            timeline.push(SessionTimelineItem {
                ts: n.ts.clone(),
                kind: "network".into(),
                event_id: n.command_id.clone(),
                command_id: n.command_id.clone(),
                severity: None,
                outcome: Some(n.outcome),
                summary: format!("{} -> {target}", n.protocol),
                detail: n.result.clone(),
            });
        }
        for d in &s_dets {
            timeline.push(SessionTimelineItem {
                ts: d.ts.clone(),
                kind: "detection".into(),
                event_id: Some(d.detection_id.clone()),
                command_id: None,
                severity: Some(d.severity),
                outcome: None,
                summary: format!("{} — {}", d.rule_id, d.title),
                detail: Some(d.confidence_rationale.clone()),
            });
        }
        timeline.sort_by(|a, b| a.ts.cmp(&b.ts));

        let started_at = timeline
            .first()
            .map(|t| t.ts.clone())
            .unwrap_or_else(now_rfc3339);
        let ended_at = s_auth
            .iter()
            .rev()
            .find(|a| matches!(a.auth_result, AuthResult::SessionEnd | AuthResult::Disconnected))
            .map(|a| a.ts.clone());

        out.push(SessionOverview {
            session_id: sid.clone(),
            src_ip,
            src_port: s_auth.iter().find_map(|a| a.src_port),
            user: s_auth.iter().find_map(|a| a.username.clone()),
            started_at,
            ended_at,
            auth_event_id: s_auth
                .iter()
                .find(|a| a.auth_result == AuthResult::Success)
                .map(|a| a.event_id.clone()),
            auth_method: s_auth
                .iter()
                .find(|a| a.auth_result == AuthResult::Success)
                .and_then(|a| a.auth_method.clone()),
            command_count: s_cmds.len(),
            decoded_command_count: s_cmds.iter().filter(|c| c.was_decoded).count(),
            network_attempt_count: s_nets.len(),
            detection_ids: s_dets.iter().map(|d| d.detection_id.clone()).collect(),
            max_severity: s_dets.iter().map(|d| d.severity).max(),
            timeline,
        });
    }
    out.sort_by(|a, b| a.started_at.cmp(&b.started_at));
    out
}

fn build_auth_campaigns(
    auth_events: &[AuthEvent],
    detections: &[DetectionView],
    filter: &AnalystFilter,
    severity_active: bool,
    matching_det_ips: &IndexSet<&str>,
    q_lower: Option<&str>,
) -> Vec<AuthCampaignSummary> {
    let mut by_ip: IndexMap<&str, Vec<&AuthEvent>> = IndexMap::new();
    for a in auth_events {
        let Some(ip) = a.src_ip.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        by_ip.entry(ip).or_default().push(a);
    }

    let mut out = Vec::new();
    for (ip, evs) in by_ip {
        if let Some(ip_f) = filter.src_ip.as_deref()
            && ip != ip_f
        {
            continue;
        }
        if let Some(sid_f) = filter.session_id.as_deref()
            && !evs.iter().any(|a| a.session_id.as_deref() == Some(sid_f))
        {
            continue;
        }
        if severity_active && !matching_det_ips.contains(ip) {
            continue;
        }
        if let Some(q) = q_lower {
            let has_user = evs.iter().any(|a| {
                a.username
                    .as_deref()
                    .is_some_and(|u| u.to_ascii_lowercase().contains(q))
            });
            if !ip.to_ascii_lowercase().contains(q) && !has_user {
                continue;
            }
        }

        let mut sorted = evs;
        sorted.sort_by(|a, b| a.ts.cmp(&b.ts));
        let mut users = IndexSet::new();
        let mut methods = IndexSet::new();
        let mut sessions = IndexSet::new();
        let mut fails = 0usize;
        let mut ok = 0usize;
        let mut invalid = 0usize;
        for a in &sorted {
            if let Some(u) = a.username.as_deref().filter(|s| !s.is_empty()) {
                users.insert(u.to_owned());
            }
            if let Some(m) = a.auth_method.as_deref().filter(|s| !s.is_empty()) {
                methods.insert(m.to_owned());
            }
            if let Some(sid) = a.session_id.as_deref().filter(|s| !s.is_empty()) {
                sessions.insert(sid.to_owned());
            }
            match a.auth_result {
                AuthResult::Failed => {
                    fails += 1;
                    if a.invalid_user == Some(true) {
                        invalid += 1;
                    }
                }
                AuthResult::Success => ok += 1,
                AuthResult::Disconnected | AuthResult::SessionEnd => {}
            }
        }
        let det_ids: Vec<String> = detections
            .iter()
            .filter(|d| d.src_ip.as_deref() == Some(ip) && d.rule_id.starts_with("BS-AUTH-"))
            .map(|d| d.detection_id.clone())
            .collect();

        out.push(AuthCampaignSummary {
            src_ip: ip.to_owned(),
            campaign_key: format!("src:{ip}"),
            first_seen: sorted.first().map(|a| a.ts.clone()).unwrap_or_default(),
            last_seen: sorted.last().map(|a| a.ts.clone()).unwrap_or_default(),
            total_attempts: sorted.len(),
            failed_attempts: fails,
            successful_logins: ok,
            invalid_user_attempts: invalid,
            distinct_usernames: users.into_iter().collect(),
            auth_methods: methods.into_iter().collect(),
            compromised_sessions: sessions.into_iter().collect(),
            auth_event_ids: sorted.iter().map(|a| a.event_id.clone()).collect(),
            detection_ids: det_ids,
            events: sorted.into_iter().cloned().collect(),
        });
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_source_ips(
    all_ips: &IndexSet<String>,
    auth_events: &[AuthEvent],
    sessions: &[SessionOverview],
    commands: &[CommandEntry],
    network_attempts: &[NetworkAttempt],
    detections: &[DetectionView],
    filter: &AnalystFilter,
    severity_active: bool,
    matching_det_ips: &IndexSet<&str>,
    q_lower: Option<&str>,
) -> Vec<SourceIpSummary> {
    let mut out = Vec::new();
    for ip in all_ips {
        if let Some(ip_f) = filter.src_ip.as_deref()
            && ip != ip_f
        {
            continue;
        }
        if severity_active && !matching_det_ips.contains(ip.as_str()) {
            continue;
        }

        let ip_auth: Vec<&AuthEvent> = auth_events
            .iter()
            .filter(|a| a.src_ip.as_deref() == Some(ip.as_str()))
            .collect();
        let ip_sessions: IndexSet<String> = sessions
            .iter()
            .filter(|s| s.src_ip.as_deref() == Some(ip.as_str()))
            .map(|s| s.session_id.clone())
            .collect();
        if let Some(sid_f) = filter.session_id.as_deref()
            && !ip_sessions.contains(sid_f)
        {
            continue;
        }
        let ip_cmds: Vec<&CommandEntry> = commands
            .iter()
            .filter(|c| c.src_ip.as_deref() == Some(ip.as_str()))
            .collect();
        let ip_nets: Vec<&NetworkAttempt> = network_attempts
            .iter()
            .filter(|n| {
                n.session_id
                    .as_deref()
                    .is_some_and(|sid| ip_sessions.contains(sid))
            })
            .collect();
        let ip_dets: Vec<&DetectionView> = detections
            .iter()
            .filter(|d| d.src_ip.as_deref() == Some(ip.as_str()))
            .collect();

        let mut usernames = IndexSet::new();
        let mut fails = 0usize;
        let mut ok = 0usize;
        let mut timestamps = Vec::new();
        for a in &ip_auth {
            timestamps.push(a.ts.as_str());
            if let Some(u) = a.username.as_deref().filter(|s| !s.is_empty()) {
                usernames.insert(u.to_owned());
            }
            match a.auth_result {
                AuthResult::Failed => fails += 1,
                AuthResult::Success => ok += 1,
                AuthResult::Disconnected | AuthResult::SessionEnd => {}
            }
        }
        for c in &ip_cmds {
            timestamps.push(c.ts.as_str());
        }
        for d in &ip_dets {
            timestamps.push(d.ts.as_str());
        }
        timestamps.sort_unstable();

        if let Some(q) = q_lower {
            let user_hit = usernames.iter().any(|u| u.to_ascii_lowercase().contains(q));
            if !ip.to_ascii_lowercase().contains(q) && !user_hit && ip_cmds.is_empty() && ip_dets.is_empty() {
                continue;
            }
        }

        out.push(SourceIpSummary {
            src_ip: ip.clone(),
            first_seen: timestamps.first().copied().unwrap_or("").to_owned(),
            last_seen: timestamps.last().copied().unwrap_or("").to_owned(),
            auth_failures: fails,
            auth_successes: ok,
            attempted_usernames: usernames.into_iter().collect(),
            session_ids: ip_sessions.into_iter().collect(),
            command_count: ip_cmds.len(),
            network_attempt_count: ip_nets.len(),
            detection_ids: ip_dets.iter().map(|d| d.detection_id.clone()).collect(),
            max_severity: ip_dets.iter().map(|d| d.severity).max(),
        });
    }
    out.sort_by(|a, b| b.max_severity.cmp(&a.max_severity).then_with(|| a.src_ip.cmp(&b.src_ip)));
    out
}

// ------------------------------------------------------------ HTTP router

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub auth_header: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub extra_headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn json<T: Serialize>(status: u16, reason: &'static str, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body,
        }
    }

    fn error(status: u16, reason: &'static str, msg: &str) -> Self {
        Self::json(status, reason, &serde_json::json!({ "error": msg }))
    }

    fn unauthorized() -> Self {
        let mut resp = Self::error(401, "Unauthorized", "valid Bearer token required");
        resp.extra_headers
            .push(("WWW-Authenticate", "Bearer realm=\"blackspider-analyst\"".into()));
        resp
    }

    fn serialize_http(&self) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.extra_headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

fn is_authorized(req: &HttpRequest, expected_token: &str) -> bool {
    let Some(header) = req.auth_header.as_deref() else {
        return false;
    };
    let Some((scheme, val)) = header.trim().split_once(char::is_whitespace) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let supplied = val.trim();
    !supplied.is_empty() && constant_time_eq(supplied.as_bytes(), expected_token.as_bytes())
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_severity(s: &str) -> Option<Severity> {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        _ => None,
    }
}

fn parse_filter_query(query: &str) -> AnalystFilter {
    let mut f = AnalystFilter::default();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(k);
        let val = percent_decode(v);
        if val.trim().is_empty() {
            continue;
        }
        match key.as_str() {
            "min_severity" => f.min_severity = parse_severity(&val),
            "severity" => f.exact_severity = parse_severity(&val),
            "session_id" => f.session_id = Some(val),
            "src_ip" => f.src_ip = Some(val),
            "q" => f.query = Some(val),
            _ => {}
        }
    }
    f
}

fn is_valid_command_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn read_allowlisted_raw_stream(config: &AnalystConfig, stream: &str) -> HttpResponse {
    if !config.allow_raw_logs {
        return HttpResponse::error(
            403,
            "Forbidden",
            "raw log serving is disabled unless --allow-raw-logs is explicitly enabled",
        );
    }
    let filename = match stream {
        "events" => "events.jsonl",
        "syscalls" => "syscalls.jsonl",
        "auth" => "auth.jsonl",
        _ => {
            return HttpResponse::error(
                400,
                "Bad Request",
                "invalid raw stream; allowed values: events, syscalls, auth",
            );
        }
    };
    let Some(dir) = config.raw_log_dir.as_deref() else {
        return HttpResponse::error(404, "Not Found", "raw log directory not configured");
    };
    let path = dir.join(filename);
    let content = match read_optional_jsonl(path) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error(500, "Internal Server Error", &e.to_string()),
    };
    let all_lines: Vec<String> = content.lines().map(str::to_owned).collect();
    let truncated_to_tail = all_lines.len() > MAX_RAW_SLICE_LINES;
    let start = all_lines.len().saturating_sub(MAX_RAW_SLICE_LINES);
    let tail_lines = all_lines[start..].to_vec();
    HttpResponse::json(
        200,
        "OK",
        &RawSliceResponse {
            schema_version: ANALYST_API_SCHEMA_VERSION,
            stream: stream.to_owned(),
            lines_returned: tail_lines.len(),
            truncated_to_tail,
            lines: tail_lines,
        },
    )
}

/// Deterministic HTTP request handler for both tests and live TCP serving.
pub fn route_request(
    req: &HttpRequest,
    dataset: &TelemetryDataset,
    config: &AnalystConfig,
) -> HttpResponse {
    if !matches!(req.method.as_str(), "GET" | "HEAD") {
        return HttpResponse::error(405, "Method Not Allowed", "read-only GET endpoint");
    }

    if req.path == "/" || req.path == "/index.html" {
        return HttpResponse {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            extra_headers: Vec::new(),
            body: ANALYST_UI_HTML.as_bytes().to_vec(),
        };
    }

    if !req.path.starts_with("/api/v1/") {
        return HttpResponse::error(404, "Not Found", "unknown route");
    }

    // Fail-closed access control: every API, trace, export, and raw endpoint requires Bearer auth.
    if !is_authorized(req, &config.token) {
        return HttpResponse::unauthorized();
    }

    let filter = parse_filter_query(&req.query);
    let schema_info = AnalystSchemaInfo {
        api_schema_version: ANALYST_API_SCHEMA_VERSION,
        auth_schema_version: AUTH_SCHEMA_VERSION,
        event_schema_version: EVENT_SCHEMA_VERSION,
        trace_schema_version: TRACE_SCHEMA_VERSION,
        network_schema_version: NETWORK_SCHEMA_VERSION,
        detection_schema_version: DETECTION_SCHEMA_VERSION,
        mitre_data_version: PINNED_MITRE_VERSION.to_owned(),
        dataset_label: dataset.label.clone(),
        raw_logs_enabled: config.allow_raw_logs,
    };

    if req.path == "/api/v1/schema" {
        return HttpResponse::json(200, "OK", &schema_info);
    }

    if let Some(cid) = req.path.strip_prefix("/api/v1/traces/") {
        if !is_valid_command_id(cid) {
            return HttpResponse::error(400, "Bad Request", "invalid command_id");
        }
        return match dataset.trace_slice(cid) {
            Some(trace) => HttpResponse::json(200, "OK", &trace),
            None => HttpResponse::error(404, "Not Found", "trace not found for command_id"),
        };
    }

    if let Some(stream) = req.path.strip_prefix("/api/v1/raw/") {
        return read_allowlisted_raw_stream(config, stream);
    }

    let snap = dataset.snapshot(&filter);
    match req.path.as_str() {
        "/api/v1/snapshot" => HttpResponse::json(200, "OK", &snap),
        "/api/v1/detections" => HttpResponse::json(200, "OK", &snap.detections),
        "/api/v1/sessions" => HttpResponse::json(200, "OK", &snap.sessions),
        "/api/v1/auth-campaigns" => HttpResponse::json(200, "OK", &snap.auth_campaigns),
        "/api/v1/source-ips" => HttpResponse::json(200, "OK", &snap.source_ips),
        "/api/v1/commands" => HttpResponse::json(200, "OK", &snap.commands),
        "/api/v1/network" => HttpResponse::json(200, "OK", &snap.network_attempts),
        "/api/v1/export.json" => {
            let bundle = AnalystExportBundle {
                export_schema_version: ANALYST_API_SCHEMA_VERSION,
                exported_at: now_rfc3339(),
                schema_info,
                snapshot: snap,
            };
            let mut resp = HttpResponse::json(200, "OK", &bundle);
            resp.extra_headers.push((
                "Content-Disposition",
                "attachment; filename=\"blackspider-investigation-v1.json\"".into(),
            ));
            resp
        }
        _ => HttpResponse::error(404, "Not Found", "unknown API endpoint"),
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 || request_line.len() > 4096 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let (path, query) = target
        .split_once('?')
        .map_or_else(|| (target.clone(), String::new()), |(p, q)| (p.to_owned(), q.to_owned()));

    let mut total_bytes = request_line.len();
    let mut auth_header = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        total_bytes += n;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if total_bytes > MAX_HTTP_HEADER_BYTES {
            return None;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("authorization")
        {
            auth_header = Some(val.trim().to_owned());
        }
    }

    Some(HttpRequest {
        method,
        path,
        query,
        auth_header,
    })
}

fn load_dataset(config: &AnalystConfig) -> Result<TelemetryDataset> {
    if config.use_fixture {
        TelemetryDataset::from_embedded_fixture()
    } else {
        TelemetryDataset::from_output_dir(&config.output_dir)
    }
}

/// Binds the minimal local HTTP analyst console after strict config validation.
pub fn serve_analyst(config: &AnalystConfig) -> Result<()> {
    config.validate()?;
    let listener = TcpListener::bind(config.bind)
        .with_context(|| format!("binding analyst server on {}", config.bind))?;
    let local_addr = listener.local_addr()?;

    println!("[analyst] listening on http://{local_addr}/");
    println!(
        "[analyst] dataset: {}",
        if config.use_fixture {
            "embedded fixture (fixtures/analyst_sample)".to_owned()
        } else {
            config.output_dir.display().to_string()
        }
    );
    if !config.bind.ip().is_loopback() {
        eprintln!(
            "[analyst] WARNING: non-loopback bind enabled (--allow-remote); terminate TLS or use SSH local forwarding before untrusted networks"
        );
    }
    if config.token_was_explicit {
        println!("[analyst] auth: Bearer token required (using operator-configured token)");
    } else {
        println!("[analyst] Bearer token (keep secret): {}", config.token);
    }

    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let Some(req) = read_http_request(&mut stream) else {
            continue;
        };
        let resp = match load_dataset(config) {
            Ok(ds) => route_request(&req, &ds, config),
            Err(e) => HttpResponse::error(500, "Internal Server Error", &e.to_string()),
        };
        let _ = stream.write_all(&resp.serialize_http());
        let _ = stream.flush();
    }
    Ok(())
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{BehavioralDetector, ObservationBatch};

    fn test_config(allow_raw: bool) -> AnalystConfig {
        AnalystConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0),
            allow_remote: false,
            token: "test-analyst-secret-token-0123456789".into(),
            token_was_explicit: true,
            allow_raw_logs: allow_raw,
            raw_log_dir: None,
            output_dir: PathBuf::from("agent_output"),
            use_fixture: true,
        }
    }

    fn req(method: &str, path: &str, query: &str, token: Option<&str>) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            auth_header: token.map(|t| format!("Bearer {t}")),
        }
    }

    #[test]
    fn binds_loopback_by_default_and_blocks_unsafe_remote_bind() {
        let mut cfg = test_config(false);
        assert!(cfg.validate().is_ok());

        // Non-loopback without allow_remote must fail.
        cfg.bind = "0.0.0.0:8787".parse().unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("--allow-remote"), "unexpected err: {err}");

        // Non-loopback with allow_remote but ephemeral or short token must fail.
        cfg.allow_remote = true;
        cfg.token_was_explicit = false;
        assert!(cfg.validate().is_err());

        cfg.token_was_explicit = true;
        cfg.token = "too-short".into();
        assert!(cfg.validate().is_err());

        // Explicit >=24-char token + allow_remote passes.
        cfg.token = "explicit-remote-token-1234567890".into();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn fixture_dataset_loads_deterministically_and_resolves_every_detection_evidence_id() {
        let ds = TelemetryDataset::from_embedded_fixture().unwrap();
        assert_eq!(ds.skipped_malformed_lines, 0, "fixture must contain zero malformed lines");
        assert_eq!(ds.detections.len(), 6);
        assert_eq!(ds.auth_events.len(), 13);
        assert_eq!(ds.network_attempts.len(), 4);

        let snap = ds.snapshot(&AnalystFilter::default());
        assert_eq!(snap.schema_version, ANALYST_API_SCHEMA_VERSION);
        assert_eq!(snap.summary.total_sessions, 2);
        assert_eq!(snap.summary.auth_failures, 9);
        assert_eq!(snap.summary.auth_successes, 2);
        assert_eq!(snap.summary.total_commands, 6);
        assert_eq!(snap.summary.decoded_commands, 1);
        assert_eq!(snap.source_ips.len(), 3);
        assert_eq!(snap.auth_campaigns.len(), 3);

        // Every displayed detection must resolve all supporting_event_ids to concrete records.
        for d in &snap.detections {
            assert_eq!(d.supporting_event_ids.len(), d.resolved_evidence.len());
            for ev in &d.resolved_evidence {
                assert_ne!(
                    ev.kind, "evidence_ref",
                    "detection {} event {} should resolve concretely, got fallback: {:?}",
                    d.detection_id, ev.event_id, ev
                );
            }
        }

        // Cross-verify fixture streams with live BehavioralDetector rules.
        let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
        let computed = detector.evaluate_batch(&ObservationBatch {
            auth_events: &ds.auth_events,
            commands: &ds.clean_commands,
            lifecycles: &ds.lifecycles,
            traces: &ds.traces,
            network_attempts: &ds.network_attempts,
        });
        let fixture_rules: IndexSet<&str> = ds.detections.iter().map(|d| d.rule_id.as_str()).collect();
        let computed_rules: IndexSet<&str> = computed.iter().map(|d| d.rule_id.as_str()).collect();
        assert_eq!(fixture_rules, computed_rules);
    }

    #[test]
    fn enforces_bearer_auth_and_blocks_raw_log_access_without_controls() {
        let ds = TelemetryDataset::from_embedded_fixture().unwrap();
        let cfg = test_config(false);

        // Public UI HTML contains zero telemetry/IPs/secrets.
        let ui = route_request(&req("GET", "/", "", None), &ds, &cfg);
        assert_eq!(ui.status, 200);
        let html = String::from_utf8_lossy(&ui.body);
        assert!(!html.contains("203.0.113.45"));
        assert!(!html.contains(&cfg.token));
        assert!(html.contains("BLACKSPIDER // LOCAL ANALYST"));

        // Every API, trace, export, and raw endpoint must fail closed without Bearer auth.
        for ep in [
            "/api/v1/schema",
            "/api/v1/snapshot",
            "/api/v1/detections",
            "/api/v1/sessions",
            "/api/v1/auth-campaigns",
            "/api/v1/source-ips",
            "/api/v1/commands",
            "/api/v1/network",
            "/api/v1/traces/19ae100-1001-c0003",
            "/api/v1/raw/events",
            "/api/v1/export.json",
        ] {
            let unauth = route_request(&req("GET", ep, "", None), &ds, &cfg);
            assert_eq!(unauth.status, 401, "{ep} must deny unauthenticated access");
            let wrong = route_request(&req("GET", ep, "", Some("wrong-token")), &ds, &cfg);
            assert_eq!(wrong.status, 401, "{ep} must deny wrong token");
        }

        // Even authenticated callers cannot read raw logs unless allow_raw_logs is explicitly true.
        let raw_denied = route_request(&req("GET", "/api/v1/raw/events", "", Some(&cfg.token)), &ds, &cfg);
        assert_eq!(raw_denied.status, 403);

        // With allow_raw_logs=true and valid token, traversal / arbitrary files stay rejected cleanly.
        let raw_dir = tempfile::tempdir().unwrap();
        fs::write(raw_dir.path().join("events.jsonl"), "{\"ok\":1}\n").unwrap();
        let mut raw_cfg = test_config(true);
        raw_cfg.raw_log_dir = Some(raw_dir.path().to_path_buf());
        let bad_stream = route_request(
            &req("GET", "/api/v1/raw/..%2Fetc%2Fpasswd", "", Some(&raw_cfg.token)),
            &ds,
            &raw_cfg,
        );
        assert_eq!(bad_stream.status, 400);

        let allowed_raw = route_request(
            &req("GET", "/api/v1/raw/events", "", Some(&raw_cfg.token)),
            &ds,
            &raw_cfg,
        );
        assert_eq!(allowed_raw.status, 200);
        let parsed_raw: RawSliceResponse = serde_json::from_slice(&allowed_raw.body).unwrap();
        assert_eq!(parsed_raw.lines, vec!["{\"ok\":1}"]);
    }

    #[test]
    fn filters_by_severity_and_exports_traceable_json_over_http_socket() {
        let dir = tempfile::tempdir().unwrap();
        let copy_files = [
            ("auth_events.jsonl", FIXTURE_AUTH),
            ("clean_events.jsonl", FIXTURE_CLEAN_EVENTS),
            ("command_telemetry.jsonl", FIXTURE_CMD_TELEMETRY),
            ("clean_syscalls.jsonl", FIXTURE_SYSCALLS),
            ("network_attempts.jsonl", FIXTURE_NETWORK),
            ("detections.jsonl", FIXTURE_DETECTIONS),
            ("intent_output_log.jsonl", FIXTURE_INTENT),
        ];
        for (name, body) in copy_files {
            fs::write(dir.path().join(name), body).unwrap();
        }
        // Also ensure resilient loading tolerates malformed trailing lines in output files.
        let mut malformed_events = fs::read_to_string(dir.path().join("clean_events.jsonl")).unwrap();
        malformed_events.push_str("{corrupt-line\n");
        fs::write(dir.path().join("clean_events.jsonl"), malformed_events).unwrap();

        let ds = TelemetryDataset::from_output_dir(dir.path()).unwrap();
        assert_eq!(ds.skipped_malformed_lines, 1);

        let cfg = test_config(false);
        // Filter min_severity=high drops the Medium BS-OBF-001 detection and keeps High detections.
        let high_resp = route_request(
            &req("GET", "/api/v1/snapshot", "min_severity=high", Some(&cfg.token)),
            &ds,
            &cfg,
        );
        assert_eq!(high_resp.status, 200);
        let high_snap: AnalystSnapshot = serde_json::from_slice(&high_resp.body).unwrap();
        assert_eq!(high_snap.detections.len(), 4);
        assert!(high_snap.detections.iter().all(|d| d.severity >= Severity::High));

        // JSON export carries schema info + filtered detections + Attachment header.
        let exp_resp = route_request(
            &req("GET", "/api/v1/export.json", "min_severity=high&src_ip=203.0.113.45", Some(&cfg.token)),
            &ds,
            &cfg,
        );
        assert_eq!(exp_resp.status, 200);
        let export: AnalystExportBundle = serde_json::from_slice(&exp_resp.body).unwrap();
        assert_eq!(export.export_schema_version, ANALYST_API_SCHEMA_VERSION);
        assert_eq!(export.snapshot.detections.len(), 3);
        assert!(exp_resp.extra_headers.iter().any(|(k, v)| *k == "Content-Disposition" && v.contains("attachment")));

        // Real TCP loopback test exercising HTTP parsing, security headers, and trace slice endpoint.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let tok = cfg.token.clone();
        let ds_clone = TelemetryDataset::from_embedded_fixture().unwrap();
        let cfg_clone = cfg.clone();

        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let parsed_req = read_http_request(&mut sock).unwrap();
            let resp = route_request(&parsed_req, &ds_clone, &cfg_clone);
            sock.write_all(&resp.serialize_http()).unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();
        write!(
            client,
            "GET /api/v1/traces/19ae100-1001-c0003 HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\n\r\n"
        )
        .unwrap();
        let mut raw_http = String::new();
        client.read_to_string(&mut raw_http).unwrap();
        handle.join().unwrap();

        assert!(raw_http.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(raw_http.contains("X-Frame-Options: DENY"));
        let (_, json_body) = raw_http.split_once("\r\n\r\n").unwrap();
        let trace: TraceSliceResponse = serde_json::from_str(json_body).unwrap();
        assert_eq!(trace.command_id, "19ae100-1001-c0003");
        assert!(trace.lines.iter().any(|l| l.text.contains("dropper")));
    }
}
