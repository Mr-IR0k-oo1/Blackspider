//! Command extraction and payload decoding.

use crate::events::{CleanCommand, Event, EventKind};
use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde::Serialize;

/// Lenient base64: padding is required, but
/// non-canonical trailing bits are accepted.
const LENIENT_B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
        .with_decode_allow_trailing_bits(true),
);

/// True if every char is printable (space allowed, other whitespace and controls not).
fn is_printable(s: &str) -> bool {
    s.chars().all(|c| c == ' ' || !(c.is_control() || c.is_whitespace()))
}

fn try_base64(cmd: &str) -> Option<String> {
    // Characters outside the alphabet are discarded, so "aGk= " still decodes.
    let filtered: String = cmd
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .collect();
    let bytes = LENIENT_B64.decode(filtered).ok()?;
    String::from_utf8(bytes).ok().filter(|s| is_printable(s))
}

/// Hex decoding: whitespace may separate byte pairs, not split them.
fn try_hex(cmd: &str) -> Option<String> {
    let mut bytes = Vec::new();
    let mut chars = cmd.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let hi = chars.next()?.to_digit(16)?;
        let lo = chars.next()?.to_digit(16)?;
        bytes.push((hi * 16 + lo) as u8);
    }
    String::from_utf8(bytes).ok().filter(|s| is_printable(s))
}

/// Decodes a base64 or hex payload if it yields printable UTF-8; otherwise
/// returns the command unchanged (trimmed).
pub fn decode_if_encoded(cmd: &str) -> String {
    let cmd = cmd.trim();
    try_base64(cmd)
        .or_else(|| try_hex(cmd))
        .unwrap_or_else(|| cmd.to_owned())
}

/// Turns one `events.jsonl` line into a cleaned command.
///
/// Returns `None` for session events, `exit`/`logout`, empty commands and
/// lines that aren't valid events (a corrupt line must not stop the cleaner).
pub fn clean_event(line: &str) -> Option<CleanCommand> {
    let event: Event = serde_json::from_str(line).ok()?;
    let EventKind::Command { cmd, .. } = event.kind else { return None };
    let typed = cmd.trim();
    if typed.is_empty() || matches!(typed, "exit" | "logout") {
        return None;
    }
    let decoded = decode_if_encoded(typed);
    let raw = (decoded != typed).then(|| typed.to_owned());
    Some(CleanCommand { ts: event.ts, session: event.session, src_ip: event.src_ip, cmd: decoded, raw })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkAttempt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub syscall: String,
    pub family: String,
    pub dst_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    pub raw: String,
}

fn parse_pid_and_rest(line: &str) -> (Option<u32>, &str) {
    let trimmed = line.trim();
    if let Some(after) = trimmed.strip_prefix("[pid")
        && let Some((pid_part, rest)) = after.split_once(']')
        && let Ok(pid) = pid_part.trim().parse::<u32>()
    {
        return (Some(pid), rest.trim_start());
    }
    if let Some((first, rest)) = trimmed.split_once(char::is_whitespace)
        && let Ok(pid) = first.parse::<u32>()
    {
        return (Some(pid), rest.trim_start());
    }
    (None, trimmed)
}

fn extract_quoted_after(text: &str, needle: &str) -> Option<String> {
    let idx = text.find(needle)?;
    let after = &text[idx + needle.len()..];
    let q_start = after.find('"')? + 1;
    let rest = &after[q_start..];
    let q_end = rest.find('"')?;
    Some(rest[..q_end].to_owned())
}

fn extract_port(text: &str) -> Option<u16> {
    let idx = text.find("htons(")?;
    let after = &text[idx + "htons(".len()..];
    let end = after.find(')')?;
    after[..end].trim().parse().ok()
}

/// Extracts an attempted outbound IPv4/IPv6 network syscall (`connect`, `sendto`,
/// `sendmsg`) from a single `strace` output line without blocking execution.
pub fn extract_network_attempt(line: &str) -> Option<NetworkAttempt> {
    let raw = line.trim();
    let (pid, call) = parse_pid_and_rest(raw);
    let syscall = ["connect", "sendto", "sendmsg"]
        .into_iter()
        .find(|name| call.strip_prefix(name).is_some_and(|rest| rest.starts_with('(')))?;

    let (family, dst_ip) = if call.contains("sa_family=AF_INET6") {
        let ip = extract_quoted_after(call, "inet_pton(AF_INET6,")
            .or_else(|| extract_quoted_after(call, "inet6_pton("))?;
        ("AF_INET6", ip)
    } else if call.contains("sa_family=AF_INET") {
        let ip = extract_quoted_after(call, "inet_addr(")?;
        ("AF_INET", ip)
    } else {
        return None;
    };

    let dst_port = extract_port(call);
    let result = if call.ends_with("<unfinished ...>") {
        Some("unfinished".to_owned())
    } else {
        call.rsplit_once(") = ").map(|(_, res)| res.trim().to_owned())
    };

    Some(NetworkAttempt {
        pid,
        syscall: syscall.to_owned(),
        family: family.to_owned(),
        dst_ip,
        dst_port,
        result,
        raw: raw.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_base64() {
        assert_eq!(decode_if_encoded("dW5hbWU="), "uname");
        assert_eq!(decode_if_encoded("  d2hvYW1p  "), "whoami");
    }

    #[test]
    fn rejects_unpadded_base64() {
        assert_eq!(decode_if_encoded("dW5hbWU"), "dW5hbWU");
    }

    #[test]
    fn decodes_hex() {
        assert_eq!(decode_if_encoded("6c73202d6c61"), "ls -la");
        assert_eq!(decode_if_encoded("6c 73"), "ls");
    }

    #[test]
    fn leaves_plain_commands_alone() {
        for cmd in ["ls", "whoami", "id", "ps aux", "netstat -an", "cat /etc/passwd"] {
            assert_eq!(decode_if_encoded(cmd), cmd);
        }
    }

    #[test]
    fn rejects_non_printable_decodes() {
        // "AAAA" decodes to NUL bytes.
        assert_eq!(decode_if_encoded("AAAA"), "AAAA");
    }

    /// Reference outputs recorded from the original agent; keeps the datasets comparable.
    #[test]
    fn matches_reference_outputs() {
        let cases = [
            ("whoami", "whoami"),
            ("echo dW5hbWU=", "echo dW5hbWU="),
            ("dW5hbWU=", "uname"),
            ("cat /etc/passwd", "cat /etc/passwd"),
            ("ls -la", "ls -la"),
            ("AAAA", "AAAA"),
            ("6c73202d6c61", "ls -la"),
            ("6c 73", "ls"),
            ("dW5hbWU", "dW5hbWU"),
            ("uname -a", "uname -a"),
            ("test", "test"),
            ("abcd", "abcd"),
            ("cafe", "cafe"),
            ("bash", "bash"),
            ("sudo su", "sudo su"),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_if_encoded(input), expected, "input {input:?}");
        }
    }

    fn command_line(cmd: &str) -> String {
        format!(r#"{{"ts":"t","session":"s1","src_ip":"10.0.0.9","event":"command","cmd":{cmd:?},"cwd":"/"}}"#)
    }

    #[test]
    fn cleans_command_events() {
        let c = clean_event(&command_line("cat /etc/passwd | head -n 3")).unwrap();
        assert_eq!(c.cmd, "cat /etc/passwd | head -n 3");
        assert_eq!(c.session, "s1");
        assert_eq!(c.src_ip.as_deref(), Some("10.0.0.9"));
        assert_eq!(c.raw, None);
    }

    #[test]
    fn keeps_the_typed_form_when_decoding() {
        let c = clean_event(&command_line("dW5hbWU=")).unwrap();
        assert_eq!(c.cmd, "uname");
        assert_eq!(c.raw.as_deref(), Some("dW5hbWU="));
    }

    #[test]
    fn skips_non_commands() {
        assert!(clean_event(r#"{"ts":"t","session":"s","event":"session_end","commands":0}"#).is_none());
        assert!(clean_event(&command_line("exit")).is_none());
        assert!(clean_event(&command_line("   ")).is_none());
        assert!(clean_event("not json").is_none());
    }

    #[test]
    fn extracts_ipv4_connect_attempts() {
        let line = r#"421  connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.216.34")}, 16) = -1 ETIMEDOUT (Connection timed out)"#;
        let a = extract_network_attempt(line).unwrap();
        assert_eq!(a.pid, Some(421));
        assert_eq!(a.syscall, "connect");
        assert_eq!(a.family, "AF_INET");
        assert_eq!(a.dst_ip, "93.184.216.34");
        assert_eq!(a.dst_port, Some(443));
        assert_eq!(a.result.as_deref(), Some("-1 ETIMEDOUT (Connection timed out)"));

        let unfinished = r#"[pid  901] connect(4, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("169.254.169.254")}, 16 <unfinished ...>"#;
        let b = extract_network_attempt(unfinished).unwrap();
        assert_eq!(b.pid, Some(901));
        assert_eq!(b.dst_ip, "169.254.169.254");
        assert_eq!(b.dst_port, Some(80));
        assert_eq!(b.result.as_deref(), Some("unfinished"));
    }

    #[test]
    fn extracts_ipv6_and_udp_sendto_attempts() {
        let v6 = r#"connect(5, {sa_family=AF_INET6, sin6_port=htons(853), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2001:4860:4860::8888", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH (Network is unreachable)"#;
        let a = extract_network_attempt(v6).unwrap();
        assert_eq!(a.pid, None);
        assert_eq!(a.family, "AF_INET6");
        assert_eq!(a.dst_ip, "2001:4860:4860::8888");
        assert_eq!(a.dst_port, Some(853));

        let udp = r#"88   sendto(3, "\x12\x34", 2, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("8.8.8.8")}, 16) = -1 EPERM (Operation not permitted)"#;
        let b = extract_network_attempt(udp).unwrap();
        assert_eq!(b.syscall, "sendto");
        assert_eq!(b.dst_ip, "8.8.8.8");
        assert_eq!(b.dst_port, Some(53));
    }

    #[test]
    fn ignores_local_unix_or_non_network_syscalls() {
        assert!(extract_network_attempt(r#"connect(3, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT"#).is_none());
        assert!(extract_network_attempt(r#"execve("/usr/bin/curl", ["curl", "1.1.1.1"], 0x7fff) = 0"#).is_none());
        assert!(extract_network_attempt("").is_none());
    }
}
