//! Event schemas exchanged between the honeypot shell and the agent.
//!
//! - `events.jsonl` (honeypot → cleaner): one [`Event`] per line.
//! - `clean_events.jsonl` (cleaner → intent): one [`CleanCommand`] per line.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EventKind {
    SessionStart { user: String, mode: SessionMode },
    Command { cmd: String, cwd: String },
    SessionEnd { commands: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    /// Interactive login with a prompt.
    Interactive,
    /// `ssh host <cmd>`: a single command, no prompt.
    Exec,
}

/// A command after cleaning, as consumed by the intent pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanCommand {
    pub ts: String,
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    /// Decoded command.
    pub cmd: String,
    /// The command as typed, present only when decoding changed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

pub fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Unique per login: milliseconds since the epoch plus the shell's PID, in hex.
pub fn new_session_id() -> String {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    format!("{millis:x}-{:x}", std::process::id())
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
            ts: "2026-11-30T04:52:29.123456Z".into(),
            session: "abc-1".into(),
            src_ip: Some("10.0.0.9".into()),
            src_port: Some(5555),
            kind: EventKind::Command { cmd: "whoami".into(), cwd: "/home/attacker".into() },
        };
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(
            json,
            r#"{"ts":"2026-11-30T04:52:29.123456Z","session":"abc-1","src_ip":"10.0.0.9","src_port":5555,"event":"command","cmd":"whoami","cwd":"/home/attacker"}"#
        );
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), e);
    }

    #[test]
    fn session_events_round_trip_without_source() {
        for kind in [
            EventKind::SessionStart { user: "attacker".into(), mode: SessionMode::Exec },
            EventKind::SessionEnd { commands: 3 },
        ] {
            let e = Event { ts: now_rfc3339(), session: new_session_id(), src_ip: None, src_port: None, kind };
            let json = serde_json::to_string(&e).unwrap();
            assert!(!json.contains("src_ip"));
            assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), e);
        }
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
