//! Event schemas exchanged between the honeypot shell and the agent.
//!
//! - `events.jsonl` (honeypot → cleaner): one [`Event`] per line (`session_start`,
//!   `command`, `command_end`, `session_end`).
//! - `syscalls.jsonl` (honeypot → cleaner): bounded [`TraceEnvelope`] chunks
//!   tagged with `session_id` and `command_id`.
//! - `clean_events.jsonl` (cleaner → intent): one [`CleanCommand`] per line.
//! - `command_telemetry.jsonl` (cleaner output): one [`CommandLifecycleRecord`] per command.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const EVENT_SCHEMA_VERSION: u32 = 1;
pub const TRACE_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    EVENT_SCHEMA_VERSION
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// RFC 3339 UTC timestamp with microseconds.
    pub ts: String,
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceStatus {
    Captured,
    Truncated,
    Empty,
    UntracedBuiltin,
    /// Handled in-process by the decoy persona simulator (not executed in `/bin/bash`).
    SimulatedPersona,
    StraceUnavailable,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EventKind {
    SessionStart {
        user: String,
        mode: SessionMode,
    },
    /// Logged BEFORE the command runs.
    Command {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command_id: Option<String>,
        cmd: String,
        cwd: String,
    },
    /// Logged AFTER the command completes (or fails to start).
    CommandEnd {
        command_id: String,
        start_ts: String,
        end_ts: String,
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_error: Option<String>,
        trace_status: TraceStatus,
        trace_bytes: u64,
        trace_truncated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trace_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trace_error: Option<String>,
    },
    SessionEnd {
        commands: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    /// Interactive login with a prompt.
    Interactive,
    /// `ssh host <cmd>`: a single command, no prompt.
    Exec,
}

/// Bounded structured trace chunk emitted per command to `syscalls.jsonl` and
/// `clean_syscalls.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEnvelope {
    pub schema_version: u32,
    pub ts: String,
    pub session_id: String,
    pub command_id: String,
    pub chunk_index: usize,
    pub is_final: bool,
    pub trace_status: TraceStatus,
    pub trace_bytes: u64,
    pub trace_truncated: bool,
    pub lines: Vec<String>,
}

/// A command after cleaning, as consumed by the intent pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanCommand {
    pub ts: String,
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Decoded command.
    pub cmd: String,
    /// The command as typed, present only when decoding changed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

/// Complete durable command lifecycle record emitted to `command_telemetry.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandLifecycleRecord {
    pub schema_version: u32,
    pub command_id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub start_ts: String,
    pub end_ts: String,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_error: Option<String>,
    pub trace_status: TraceStatus,
    pub trace_bytes: u64,
    pub trace_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_error: Option<String>,
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Unique per login: milliseconds since the epoch, shell PID, and monotonic counter in hex.
pub fn new_session_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{millis:x}-{:x}-{seq:x}", std::process::id())
}

/// Unique per command inside a session, generated before execution.
pub fn new_command_id(session_id: &str, seq: usize) -> String {
    format!("{session_id}-c{seq:04x}")
}

/// Splits `SSH_CONNECTION` ("client_ip client_port server_ip server_port").
pub fn parse_ssh_connection(value: &str) -> (Option<String>, Option<u16>) {
    let mut parts = value.split_whitespace();
    let ip = parts.next().map(str::to_owned);
    let port = parts.next().and_then(|p| p.parse().ok());
    (ip, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_event_json_shape() {
        let e = Event {
            schema_version: EVENT_SCHEMA_VERSION,
            ts: "2026-11-30T04:52:29.123456Z".into(),
            session: "abc-1".into(),
            src_ip: Some("10.0.0.9".into()),
            src_port: Some(5555),
            kind: EventKind::Command {
                command_id: Some("abc-1-c0001".into()),
                cmd: "whoami".into(),
                cwd: "/home/deploy".into(),
            },
        };
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(
            json,
            r#"{"schema_version":1,"ts":"2026-11-30T04:52:29.123456Z","session":"abc-1","src_ip":"10.0.0.9","src_port":5555,"event":"command","command_id":"abc-1-c0001","cmd":"whoami","cwd":"/home/deploy"}"#
        );
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), e);
    }

    #[test]
    fn session_events_round_trip_without_source() {
        for kind in [
            EventKind::SessionStart { user: "deploy".into(), mode: SessionMode::Exec },
            EventKind::SessionEnd { commands: 3 },
        ] {
            let e = Event {
                schema_version: EVENT_SCHEMA_VERSION,
                ts: now_rfc3339(),
                session: new_session_id(),
                src_ip: None,
                src_port: None,
                kind,
            };
            let json = serde_json::to_string(&e).unwrap();
            assert!(!json.contains("src_ip"));
            assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), e);
        }
    }

    #[test]
    fn legacy_event_without_schema_version_or_command_id_still_deserializes() {
        let legacy = r#"{"ts":"2026-11-30T04:52:29.123456Z","session":"abc-1","event":"command","cmd":"id","cwd":"/"}"#;
        let parsed: Event = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.schema_version, EVENT_SCHEMA_VERSION);
        assert!(matches!(
            parsed.kind,
            EventKind::Command { command_id: None, ref cmd, .. } if cmd == "id"
        ));
    }

    #[test]
    fn parses_ssh_connection() {
        assert_eq!(parse_ssh_connection("10.0.0.9 5555 10.0.0.2 22"), (Some("10.0.0.9".into()), Some(5555)));
        assert_eq!(parse_ssh_connection(""), (None, None));
        assert_eq!(parse_ssh_connection("::1 x"), (Some("::1".into()), None));
    }

    #[test]
    fn session_ids_are_distinct_over_time() {
        let a = new_session_id();
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_ne!(a, new_session_id());
    }
}
