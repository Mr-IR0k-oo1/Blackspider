//! Command extraction and payload decoding.

use crate::events::{CleanCommand, Event, EventKind};
use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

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
}
