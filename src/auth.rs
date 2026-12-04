//! Structured SSH authentication telemetry, OpenSSH syslog parsing, and
//! correlation with `fake-shell` sessions.
//!
//! Source of truth: `sshd` (`SyslogFacility AUTH`, `LogLevel VERBOSE`) emits
//! authentication and disconnect records to `/dev/log` inside the honeypot
//! container, where `auth-logger` parses them into `/var/log/sysstat/auth.jsonl`
//! (`0640 root:telemetry`). `comm-agent` tails `auth.jsonl` alongside
//! `events.jsonl` and correlates `fake-shell` `session_id`s onto
//! `agent_output/auth_events.jsonl`.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::events::{Event, EventKind, now_rfc3339};

pub const AUTH_SCHEMA_VERSION: u32 = 1;
const MAX_CORRELATION_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthResult {
    Success,
    Failed,
    Disconnected,
    SessionEnd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthEvent {
    pub schema_version: u32,
    pub ts: String,
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub auth_result: AuthResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sshd_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_user: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preauth: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commands: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

pub fn new_auth_event_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("auth-{millis:x}-{:x}-{seq:x}", std::process::id())
}

/// Strips ASCII control characters so untrusted SSH usernames/banners cannot
/// inject terminal escapes or newlines into logs.
fn sanitize_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Parses an RFC 3164/5424 syslog datagram from `sshd` into an [`AuthEvent`].
/// Ignores non-`sshd` programs (such as `pam_unix` duplicates) and non-auth
/// informational lines. Returns `None` on malformed or unrecognized messages.
pub fn parse_sshd_syslog(datagram: &str) -> Option<AuthEvent> {
    parse_sshd_syslog_with_ts(datagram, now_rfc3339(), new_auth_event_id())
}

pub fn parse_sshd_syslog_with_ts(datagram: &str, ts: String, event_id: String) -> Option<AuthEvent> {
    let trimmed = datagram.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (sshd_pid, msg) = extract_sshd_pid_and_message(trimmed)?;
    let (body, preauth) = match msg.strip_suffix(" [preauth]") {
        Some(rest) => (rest.trim_end(), Some(true)),
        None => (msg.trim(), None),
    };

    if let Some(rest) = body.strip_prefix("Accepted ") {
        return parse_accepted_or_failed(rest, AuthResult::Success, ts, event_id, sshd_pid);
    }
    if let Some(rest) = body.strip_prefix("Failed ") {
        return parse_accepted_or_failed(rest, AuthResult::Failed, ts, event_id, sshd_pid);
    }
    if let Some(rest) = body.strip_prefix("Invalid user ") {
        let (user, src_ip, src_port) = split_user_from_ip_port(rest)?;
        return Some(base_event(
            ts,
            event_id,
            AuthResult::Failed,
            src_ip,
            src_port,
            Some(user),
            None,
            sshd_pid,
            Some(true),
            preauth,
            Some("invalid_user".into()),
        ));
    }
    if let Some(rest) = body.strip_prefix("User ")
        && let Some((user_part, reason_part)) = rest.split_once(" not allowed because ")
        && let Some((user, src_ip)) = split_user_from_ip(user_part)
    {
        return Some(base_event(
            ts,
            event_id,
            AuthResult::Failed,
            Some(src_ip),
            None,
            Some(user),
            None,
            sshd_pid,
            None,
            preauth,
            Some(sanitize_text(reason_part)),
        ));
    }
    if let Some(rest) = body.strip_prefix("maximum authentication attempts exceeded for ") {
        let clean = rest.strip_suffix(" ssh2").unwrap_or(rest).trim();
        let (invalid_user, user_rest) = strip_user_prefix(clean);
        let (user, src_ip, src_port) = split_user_from_ip_port(user_rest)?;
        return Some(base_event(
            ts,
            event_id,
            AuthResult::Failed,
            src_ip,
            src_port,
            Some(user),
            None,
            sshd_pid,
            invalid_user,
            preauth.or(Some(true)),
            Some("max_auth_attempts_exceeded".into()),
        ));
    }
    if let Some(rest) = body.strip_prefix("Disconnecting ") {
        let (user_and_ip, reason) = rest
            .split_once(':')
            .map_or((rest, "disconnecting"), |(l, r)| (l, r.trim()));
        let actor = parse_actor_ip_port(user_and_ip)?;
        let result = if reason.to_ascii_lowercase().contains("authentication failure") {
            AuthResult::Failed
        } else {
            AuthResult::Disconnected
        };
        return Some(base_event(
            ts,
            event_id,
            result,
            actor.src_ip,
            actor.src_port,
            actor.username,
            None,
            sshd_pid,
            actor.invalid_user,
            preauth,
            Some(sanitize_text(reason)),
        ));
    }
    for (prefix, reason, default_preauth) in [
        ("Disconnected from ", "disconnected", Some(false)),
        ("Connection closed by ", "connection_closed", None),
        ("Connection reset by ", "connection_reset", None),
    ] {
        if let Some(rest) = body.strip_prefix(prefix) {
            let actor = parse_actor_ip_port(rest)?;
            return Some(base_event(
                ts,
                event_id,
                AuthResult::Disconnected,
                actor.src_ip,
                actor.src_port,
                actor.username,
                None,
                sshd_pid,
                actor.invalid_user,
                preauth.or(default_preauth),
                Some(reason.into()),
            ));
        }
    }
    if let Some(rest) = body.strip_prefix("Received disconnect from ") {
        let (addr_part, reason_part) = rest.split_once(':').unwrap_or((rest, "disconnect"));
        let (src_ip, src_port) = parse_ip_port(addr_part)?;
        let reason = reason_part
            .split_once(':')
            .map_or(reason_part, |(_, r)| r)
            .trim();
        return Some(base_event(
            ts,
            event_id,
            AuthResult::Disconnected,
            Some(src_ip),
            src_port,
            None,
            None,
            sshd_pid,
            None,
            preauth,
            Some(sanitize_text(reason)),
        ));
    }
    if let Some(rest) = body
        .strip_prefix("Timeout before authentication for ")
        .or_else(|| body.strip_prefix("Did not receive identification string from "))
    {
        let (src_ip, src_port) = parse_ip_port(rest)?;
        let reason = if body.starts_with("Timeout") {
            "auth_timeout"
        } else {
            "missing_ssh_identification"
        };
        return Some(base_event(
            ts,
            event_id,
            AuthResult::Disconnected,
            Some(src_ip),
            src_port,
            None,
            None,
            sshd_pid,
            None,
            Some(true),
            Some(reason.into()),
        ));
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn base_event(
    ts: String,
    event_id: String,
    auth_result: AuthResult,
    src_ip: Option<String>,
    src_port: Option<u16>,
    username: Option<String>,
    auth_method: Option<String>,
    sshd_pid: Option<u32>,
    invalid_user: Option<bool>,
    preauth: Option<bool>,
    reason: Option<String>,
) -> AuthEvent {
    AuthEvent {
        schema_version: AUTH_SCHEMA_VERSION,
        ts,
        event_id,
        src_ip,
        src_port,
        username,
        auth_result,
        auth_method,
        session_id: None,
        auth_event_id: None,
        sshd_pid,
        invalid_user,
        preauth,
        reason,
        commands: None,
        duration_ms: None,
    }
}

fn extract_sshd_pid_and_message(datagram: &str) -> Option<(Option<u32>, &str)> {
    // Strip optional `<PRI>` prefix.
    let no_pri = if datagram.starts_with('<')
        && let Some(end) = datagram.find('>')
    {
        &datagram[end + 1..]
    } else {
        datagram
    };

    // Find `sshd[PID]: ` or `sshd: ` in syslog header so RFC3164/RFC5424/bare
    // headers all parse uniformly without accepting e.g. `pam_unix(sshd:auth):`.
    if let Some(idx) = no_pri.find("sshd[") {
        if idx > 0 && !no_pri[..idx].ends_with(char::is_whitespace) {
            return None;
        }
        let after = &no_pri[idx + "sshd[".len()..];
        let (pid_str, rest) = after.split_once("]:")?;
        let pid = pid_str.trim().parse::<u32>().ok()?;
        return Some((Some(pid), rest.trim_start()));
    }
    if let Some(idx) = no_pri.find("sshd:") {
        if idx > 0 && !no_pri[..idx].ends_with(char::is_whitespace) {
            return None;
        }
        return Some((None, no_pri[idx + "sshd:".len()..].trim_start()));
    }
    None
}

fn parse_accepted_or_failed(
    rest: &str,
    auth_result: AuthResult,
    ts: String,
    event_id: String,
    sshd_pid: Option<u32>,
) -> Option<AuthEvent> {
    let (method, after_for) = rest.split_once(" for ")?;
    let method = sanitize_text(method);
    if method.is_empty() {
        return None;
    }

    let (invalid_user, user_and_addr) = strip_user_prefix(after_for);
    // Trim trailing `ssh2` / `ssh2: <key_type> <fingerprint>` from the right so
    // an arbitrary username containing `" from "` cannot spoof `src_ip`/`src_port`.
    let (before_proto, detail) = match user_and_addr.rsplit_once(" ssh2") {
        Some((head, tail)) => {
            let clean_tail = tail.trim_start_matches(':').trim();
            (head, (!clean_tail.is_empty()).then(|| sanitize_text(clean_tail)))
        }
        None => (user_and_addr, None),
    };

    let (user, src_ip, src_port) = split_user_from_ip_port(before_proto)?;
    Some(base_event(
        ts,
        event_id,
        auth_result,
        src_ip,
        src_port,
        Some(user),
        Some(method),
        sshd_pid,
        invalid_user,
        (auth_result == AuthResult::Success).then_some(false),
        detail,
    ))
}

fn strip_user_prefix(s: &str) -> (Option<bool>, &str) {
    if let Some(rest) = s.strip_prefix("invalid user ") {
        (Some(true), rest)
    } else if let Some(rest) = s.strip_prefix("authenticating user ") {
        (Some(false), rest)
    } else {
        (None, s)
    }
}

/// Splits `<username> from <ip> port <port>` from the right so usernames with
/// spaces or `"from"` cannot spoof `src_ip` / `src_port`.
fn split_user_from_ip_port(s: &str) -> Option<(String, Option<String>, Option<u16>)> {
    let (user_raw, addr_raw) = s.rsplit_once(" from ")?;
    let (ip, port) = parse_ip_port(addr_raw)?;
    let user = sanitize_text(user_raw);
    (!user.is_empty()).then_some((user, Some(ip), port))
}

fn split_user_from_ip(s: &str) -> Option<(String, String)> {
    let (user_raw, ip_raw) = s.rsplit_once(" from ")?;
    let ip: IpAddr = ip_raw.trim().parse().ok()?;
    let user = sanitize_text(user_raw);
    (!user.is_empty()).then_some((user, ip.to_string()))
}

struct ActorAddr {
    username: Option<String>,
    src_ip: Option<String>,
    src_port: Option<u16>,
    invalid_user: Option<bool>,
}

fn parse_actor_ip_port(s: &str) -> Option<ActorAddr> {
    let trimmed = s.trim();
    for (prefix, invalid) in [
        ("invalid user ", Some(true)),
        ("authenticating user ", Some(false)),
        ("user ", Some(false)),
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            // Format: `<user> <ip> port <port>`
            let (left, port_str) = rest.rsplit_once(" port ")?;
            let port = port_str.trim().parse::<u16>().ok();
            let (user_raw, ip_raw) = left.rsplit_once(char::is_whitespace)?;
            let ip: IpAddr = ip_raw.trim().parse().ok()?;
            let user = sanitize_text(user_raw);
            return Some(ActorAddr {
                username: (!user.is_empty()).then_some(user),
                src_ip: Some(ip.to_string()),
                src_port: port,
                invalid_user: invalid,
            });
        }
    }
    let (ip, port) = parse_ip_port(trimmed)?;
    Some(ActorAddr { username: None, src_ip: Some(ip), src_port: port, invalid_user: None })
}

fn parse_ip_port(s: &str) -> Option<(String, Option<u16>)> {
    let trimmed = s.trim();
    if let Some((ip_raw, port_raw)) = trimmed.rsplit_once(" port ") {
        let ip: IpAddr = ip_raw.trim().parse().ok()?;
        let port = port_raw.split_whitespace().next()?.parse::<u16>().ok();
        return Some((ip.to_string(), port));
    }
    let ip: IpAddr = trimmed.split_whitespace().next()?.parse().ok()?;
    Some((ip.to_string(), None))
}

/// Parses one JSONL line from `auth.jsonl`. Malformed lines or unsupported
/// schema versions are ignored (`None`) so the agent never crashes.
pub fn parse_auth_event_line(line: &str) -> Option<AuthEvent> {
    let mut ev: AuthEvent = serde_json::from_str(line).ok()?;
    if ev.schema_version != AUTH_SCHEMA_VERSION {
        return None;
    }
    if ev.ts.trim().is_empty() || ev.event_id.trim().is_empty() {
        return None;
    }
    if let Some(ref mut user) = ev.username {
        *user = sanitize_text(user);
    }
    Some(ev)
}

#[derive(Clone)]
struct PendingAuth {
    event_id: String,
    ts: String,
}

#[derive(Clone)]
struct SessionRecord {
    src_ip: Option<String>,
    src_port: Option<u16>,
    username: String,
    start_ts: String,
    auth_event_id: Option<String>,
}

/// Bounded in-memory correlator linking `auth.jsonl` (`sshd`) events with
/// `events.jsonl` (`fake-shell`) session IDs via `(src_ip, src_port, username)`.
#[derive(Default)]
pub struct AuthCorrelator {
    active_auth: IndexMap<(String, u16, String), PendingAuth>,
    sessions_by_conn: IndexMap<(String, u16, String), String>,
    sessions_by_ip_port: IndexMap<(String, u16), (String, String)>,
    sessions: IndexMap<String, SessionRecord>,
    order: VecDeque<String>,
}

impl AuthCorrelator {
    fn evict_if_full(&mut self) {
        while self.sessions.len() >= MAX_CORRELATION_ENTRIES {
            let Some(oldest_sid) = self.order.pop_front() else { break };
            if let Some(rec) = self.sessions.shift_remove(&oldest_sid)
                && let (Some(ip), Some(port)) = (rec.src_ip, rec.src_port)
            {
                self.sessions_by_conn.shift_remove(&(ip.clone(), port, rec.username));
                self.sessions_by_ip_port.shift_remove(&(ip, port));
            }
        }
        while self.active_auth.len() >= MAX_CORRELATION_ENTRIES {
            self.active_auth.shift_remove_index(0);
        }
    }

    pub fn has_session_for(&self, src_ip: &str, src_port: u16, user: &str) -> bool {
        self.sessions_by_conn
            .contains_key(&(src_ip.to_owned(), src_port, user.to_owned()))
    }

    pub fn on_shell_event(&mut self, ev: &Event) -> Option<AuthEvent> {
        match &ev.kind {
            EventKind::SessionStart { user, .. } => {
                self.evict_if_full();
                let mut auth_event_id = None;
                if let (Some(ip), Some(port)) = (&ev.src_ip, ev.src_port) {
                    let key = (ip.clone(), port, user.clone());
                    self.sessions_by_conn.insert(key.clone(), ev.session.clone());
                    self.sessions_by_ip_port.insert((ip.clone(), port), (ev.session.clone(), user.clone()));
                    if let Some(pending) = self.active_auth.shift_remove(&key) {
                        auth_event_id = Some(pending.event_id);
                    }
                }
                self.sessions.insert(
                    ev.session.clone(),
                    SessionRecord {
                        src_ip: ev.src_ip.clone(),
                        src_port: ev.src_port,
                        username: user.clone(),
                        start_ts: ev.ts.clone(),
                        auth_event_id,
                    },
                );
                self.order.push_back(ev.session.clone());
                None
            }
            EventKind::SessionEnd { commands } => {
                let rec = self.sessions.get(&ev.session).cloned();
                let (username, auth_event_id, duration_ms) = match rec {
                    Some(r) => (
                        Some(r.username),
                        r.auth_event_id,
                        elapsed_ms(&r.start_ts, &ev.ts),
                    ),
                    None => (None, None, None),
                };
                Some(AuthEvent {
                    schema_version: AUTH_SCHEMA_VERSION,
                    ts: ev.ts.clone(),
                    event_id: new_auth_event_id(),
                    src_ip: ev.src_ip.clone(),
                    src_port: ev.src_port,
                    username,
                    auth_result: AuthResult::SessionEnd,
                    auth_method: None,
                    session_id: Some(ev.session.clone()),
                    auth_event_id,
                    sshd_pid: None,
                    invalid_user: None,
                    preauth: Some(false),
                    reason: Some("session_end".into()),
                    commands: Some(*commands),
                    duration_ms,
                })
            }
            EventKind::Command { .. } | EventKind::CommandEnd { .. } => None,
        }
    }

    pub fn correlate_auth(&mut self, mut ev: AuthEvent) -> AuthEvent {
        self.evict_if_full();
        match ev.auth_result {
            AuthResult::Success => {
                if let (Some(ip), Some(port), Some(user)) =
                    (ev.src_ip.clone(), ev.src_port, ev.username.clone())
                {
                    let key = (ip, port, user);
                    if let Some(sid) = self.sessions_by_conn.get(&key).cloned() {
                        ev.session_id = Some(sid.clone());
                        if let Some(rec) = self.sessions.get_mut(&sid) {
                            rec.auth_event_id = Some(ev.event_id.clone());
                        }
                    } else {
                        self.active_auth.insert(
                            key,
                            PendingAuth { event_id: ev.event_id.clone(), ts: ev.ts.clone() },
                        );
                    }
                }
            }
            AuthResult::Disconnected if ev.preauth != Some(true) => {
                if let (Some(ip), Some(port)) = (&ev.src_ip, ev.src_port) {
                    let matched = if let Some(user) = &ev.username {
                        self.sessions_by_conn
                            .get(&(ip.clone(), port, user.clone()))
                            .map(|sid| (sid.clone(), user.clone()))
                    } else {
                        self.sessions_by_ip_port.get(&(ip.clone(), port)).cloned()
                    };
                    if let Some((sid, user)) = matched {
                        ev.session_id = Some(sid.clone());
                        if ev.username.is_none() {
                            ev.username = Some(user);
                        }
                        if let Some(rec) = self.sessions.get(&sid) {
                            ev.auth_event_id = rec.auth_event_id.clone();
                            ev.duration_ms = elapsed_ms(&rec.start_ts, &ev.ts);
                        }
                    } else if let Some(user) = &ev.username
                        && let Some(pending) = self.active_auth.get(&(ip.clone(), port, user.clone()))
                    {
                        ev.auth_event_id = Some(pending.event_id.clone());
                        ev.duration_ms = elapsed_ms(&pending.ts, &ev.ts);
                    }
                }
            }
            AuthResult::Failed | AuthResult::Disconnected | AuthResult::SessionEnd => {}
        }
        ev
    }
}

fn elapsed_ms(start_rfc3339: &str, end_rfc3339: &str) -> Option<u64> {
    let s: DateTime<Utc> = DateTime::parse_from_rfc3339(start_rfc3339).ok()?.into();
    let e: DateTime<Utc> = DateTime::parse_from_rfc3339(end_rfc3339).ok()?.into();
    let ms = (e - s).num_milliseconds();
    (ms >= 0).then_some(ms as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::SessionMode;

    #[test]
    fn parses_successful_password_and_publickey_logins() {
        let pw = parse_sshd_syslog_with_ts(
            "<38>Dec  4 01:57:00 web-prod-01 sshd[42]: Accepted password for deploy from 10.0.0.9 port 55555 ssh2",
            "2026-12-04T01:57:00.000001Z".into(),
            "e1".into(),
        )
        .unwrap();
        assert_eq!(pw.schema_version, AUTH_SCHEMA_VERSION);
        assert_eq!(pw.auth_result, AuthResult::Success);
        assert_eq!(pw.auth_method.as_deref(), Some("password"));
        assert_eq!(pw.username.as_deref(), Some("deploy"));
        assert_eq!(pw.src_ip.as_deref(), Some("10.0.0.9"));
        assert_eq!(pw.src_port, Some(55555));
        assert_eq!(pw.sshd_pid, Some(42));
        assert_eq!(pw.preauth, Some(false));

        let pk = parse_sshd_syslog_with_ts(
            "<38>Dec  4 01:57:01 web-prod-01 sshd[43]: Accepted publickey for deploy from 2001:db8::1 port 41000 ssh2: ED25519 SHA256:abc",
            "2026-12-04T01:57:01.000001Z".into(),
            "e2".into(),
        )
        .unwrap();
        assert_eq!(pk.auth_result, AuthResult::Success);
        assert_eq!(pk.auth_method.as_deref(), Some("publickey"));
        assert_eq!(pk.src_ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(pk.reason.as_deref(), Some("ED25519 SHA256:abc"));
    }

    #[test]
    fn parses_failed_logins_and_resists_username_spoofing() {
        let failed = parse_sshd_syslog_with_ts(
            "<38>Dec  4 01:57:02 web-prod-01 sshd[44]: Failed password for invalid user admin from 198.51.100.7 port 33221 ssh2",
            "2026-12-04T01:57:02.000001Z".into(),
            "e3".into(),
        )
        .unwrap();
        assert_eq!(failed.auth_result, AuthResult::Failed);
        assert_eq!(failed.auth_method.as_deref(), Some("password"));
        assert_eq!(failed.username.as_deref(), Some("admin"));
        assert_eq!(failed.invalid_user, Some(true));
        assert_eq!(failed.src_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(failed.src_port, Some(33221));

        // Attacker injects `" from 9.9.9.9 port 9999"` inside username: rsplit must take real peer IP/port.
        let spoof = parse_sshd_syslog_with_ts(
            "<38>Dec  4 01:57:03 web-prod-01 sshd[45]: Failed password for invalid user bob from 9.9.9.9 port 9999 from 10.0.0.9 port 44444 ssh2",
            "2026-12-04T01:57:03.000001Z".into(),
            "e4".into(),
        )
        .unwrap();
        assert_eq!(spoof.src_ip.as_deref(), Some("10.0.0.9"));
        assert_eq!(spoof.src_port, Some(44444));
        assert_eq!(spoof.username.as_deref(), Some("bob from 9.9.9.9 port 9999"));
    }

    #[test]
    fn parses_policy_rejections_and_disconnects() {
        let allow_users = parse_sshd_syslog_with_ts(
            "<38>Dec  4 01:57:04 web-prod-01 sshd[46]: User root from 10.0.0.9 not allowed because not listed in AllowUsers",
            "t".into(),
            "e5".into(),
        )
        .unwrap();
        assert_eq!(allow_users.auth_result, AuthResult::Failed);
        assert_eq!(allow_users.username.as_deref(), Some("root"));
        assert_eq!(allow_users.src_ip.as_deref(), Some("10.0.0.9"));
        assert_eq!(allow_users.src_port, None);
        assert_eq!(allow_users.reason.as_deref(), Some("not listed in AllowUsers"));

        let disc = parse_sshd_syslog_with_ts(
            "<38>Dec  4 01:57:05 web-prod-01 sshd[47]: Disconnected from user deploy 10.0.0.9 port 55555",
            "t".into(),
            "e6".into(),
        )
        .unwrap();
        assert_eq!(disc.auth_result, AuthResult::Disconnected);
        assert_eq!(disc.username.as_deref(), Some("deploy"));
        assert_eq!(disc.src_ip.as_deref(), Some("10.0.0.9"));
        assert_eq!(disc.src_port, Some(55555));
        assert_eq!(disc.preauth, Some(false));

        let preauth_close = parse_sshd_syslog_with_ts(
            "<38>Dec  4 01:57:06 web-prod-01 sshd[48]: Connection closed by authenticating user deploy 10.0.0.9 port 55556 [preauth]",
            "t".into(),
            "e7".into(),
        )
        .unwrap();
        assert_eq!(preauth_close.auth_result, AuthResult::Disconnected);
        assert_eq!(preauth_close.preauth, Some(true));
        assert_eq!(preauth_close.src_port, Some(55556));
    }

    #[test]
    fn handles_malformed_non_sshd_and_partial_inputs_without_failing() {
        assert!(parse_sshd_syslog("").is_none());
        assert!(parse_sshd_syslog("not a syslog line").is_none());
        assert!(parse_sshd_syslog("<86>Dec 4 01:57:00 host pam_unix(sshd:auth): authentication failure; user=deploy").is_none());
        assert!(parse_sshd_syslog("<38>Dec 4 01:57:00 host sshd[10]: Server listening on 0.0.0.0 port 22.").is_none());

        assert!(parse_auth_event_line("not json").is_none());
        assert!(parse_auth_event_line(r#"{"schema_version":99,"ts":"t","event_id":"e","auth_result":"failed"}"#).is_none());
        assert!(parse_auth_event_line(r#"{"schema_version":1,"ts":"","event_id":"e","auth_result":"failed"}"#).is_none());

        // Partial event with missing optional fields must deserialize cleanly.
        let partial = parse_auth_event_line(
            r#"{"schema_version":1,"ts":"2026-12-04T01:57:00Z","event_id":"e1","auth_result":"failed"}"#,
        )
        .unwrap();
        assert_eq!(partial.src_ip, None);
        assert_eq!(partial.src_port, None);
        assert_eq!(partial.username, None);
        assert_eq!(partial.auth_method, None);
        assert_eq!(partial.session_id, None);
    }

    #[test]
    fn correlates_auth_success_disconnect_and_shell_session_id_in_either_order() {
        use crate::events::EVENT_SCHEMA_VERSION;
        let mut corr = AuthCorrelator::default();

        // Case A: SessionStart arrives before auth_success is processed.
        let start = Event {
            schema_version: EVENT_SCHEMA_VERSION,
            ts: "2026-12-04T01:57:00.100000Z".into(),
            session: "sess-1".into(),
            src_ip: Some("10.0.0.9".into()),
            src_port: Some(55555),
            kind: EventKind::SessionStart { user: "deploy".into(), mode: SessionMode::Interactive },
        };
        assert!(corr.on_shell_event(&start).is_none());

        let auth = parse_sshd_syslog_with_ts(
            "sshd[10]: Accepted password for deploy from 10.0.0.9 port 55555 ssh2",
            "2026-12-04T01:57:00.050000Z".into(),
            "auth-1".into(),
        )
        .unwrap();
        let correlated = corr.correlate_auth(auth);
        assert_eq!(correlated.session_id.as_deref(), Some("sess-1"));

        let disc = parse_sshd_syslog_with_ts(
            "sshd[10]: Received disconnect from 10.0.0.9 port 55555:11: disconnected by user",
            "2026-12-04T01:57:05.100000Z".into(),
            "auth-2".into(),
        )
        .unwrap();
        let disc_corr = corr.correlate_auth(disc);
        assert_eq!(disc_corr.session_id.as_deref(), Some("sess-1"));
        assert_eq!(disc_corr.username.as_deref(), Some("deploy"));
        assert_eq!(disc_corr.auth_event_id.as_deref(), Some("auth-1"));
        assert_eq!(disc_corr.duration_ms, Some(5000));

        let end = Event {
            schema_version: EVENT_SCHEMA_VERSION,
            ts: "2026-12-04T01:57:05.200000Z".into(),
            session: "sess-1".into(),
            src_ip: Some("10.0.0.9".into()),
            src_port: Some(55555),
            kind: EventKind::SessionEnd { commands: 4 },
        };
        let end_ev = corr.on_shell_event(&end).unwrap();
        assert_eq!(end_ev.auth_result, AuthResult::SessionEnd);
        assert_eq!(end_ev.session_id.as_deref(), Some("sess-1"));
        assert_eq!(end_ev.auth_event_id.as_deref(), Some("auth-1"));
        assert_eq!(end_ev.commands, Some(4));
        assert_eq!(end_ev.duration_ms, Some(5100));

        // Case B: auth_success arrives before SessionStart; SessionEnd still carries auth_event_id.
        let auth2 = parse_sshd_syslog_with_ts(
            "sshd[11]: Accepted password for deploy from 10.0.0.9 port 55556 ssh2",
            "2026-12-04T01:58:00.000000Z".into(),
            "auth-3".into(),
        )
        .unwrap();
        let unlinked = corr.correlate_auth(auth2);
        assert_eq!(unlinked.session_id, None);

        let start2 = Event {
            schema_version: EVENT_SCHEMA_VERSION,
            ts: "2026-12-04T01:58:00.020000Z".into(),
            session: "sess-2".into(),
            src_ip: Some("10.0.0.9".into()),
            src_port: Some(55556),
            kind: EventKind::SessionStart { user: "deploy".into(), mode: SessionMode::Exec },
        };
        corr.on_shell_event(&start2);
        let end2 = Event {
            schema_version: EVENT_SCHEMA_VERSION,
            ts: "2026-12-04T01:58:00.520000Z".into(),
            session: "sess-2".into(),
            src_ip: Some("10.0.0.9".into()),
            src_port: Some(55556),
            kind: EventKind::SessionEnd { commands: 1 },
        };
        let end_ev2 = corr.on_shell_event(&end2).unwrap();
        assert_eq!(end_ev2.session_id.as_deref(), Some("sess-2"));
        assert_eq!(end_ev2.auth_event_id.as_deref(), Some("auth-3"));
        assert_eq!(end_ev2.duration_ms, Some(500));
    }

    #[test]
    fn auth_event_schema_serializes_stable_versioned_json() {
        let ev = AuthEvent {
            schema_version: AUTH_SCHEMA_VERSION,
            ts: "2026-12-04T01:57:00.000001Z".into(),
            event_id: "auth-1".into(),
            src_ip: Some("10.0.0.9".into()),
            src_port: Some(55555),
            username: Some("deploy".into()),
            auth_result: AuthResult::Success,
            auth_method: Some("password".into()),
            session_id: Some("1a22ae6fdd5-4d68".into()),
            auth_event_id: None,
            sshd_pid: Some(42),
            invalid_user: None,
            preauth: Some(false),
            reason: None,
            commands: None,
            duration_ms: None,
        };
        let v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&ev).unwrap()).unwrap();
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            [
                "schema_version",
                "ts",
                "event_id",
                "src_ip",
                "src_port",
                "username",
                "auth_result",
                "auth_method",
                "session_id",
                "sshd_pid",
                "preauth"
            ]
        );
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["auth_result"], "success");
        assert_eq!(parse_auth_event_line(&serde_json::to_string(&ev).unwrap()).unwrap(), ev);
    }
}
