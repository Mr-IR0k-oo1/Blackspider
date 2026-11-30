//! Command extraction and payload decoding.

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

/// Extracts the command from a `fake_shell.sh` line: `<date> | <SSH_CONNECTION> | <cmd>`.
///
/// Splitting on the *last* `|` would truncate piped commands
/// (`cat /etc/passwd | head` → `head`). This takes everything after the second
/// separator instead, falling back to the last separator for two-field lines.
pub fn extract_command(line: &str) -> Option<String> {
    let mut parts = line.splitn(3, '|').skip(1);
    let cmd = match (parts.next(), parts.next()) {
        (_, Some(rest)) => rest,
        (Some(second), None) => second,
        (None, None) => return None,
    };
    Some(cmd.trim().to_owned())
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

    #[test]
    fn extracts_command_field() {
        let line = "Sat Nov 28 10:00:00 UTC 2026 | 172.18.0.1 50000 172.18.0.2 22 | whoami";
        assert_eq!(extract_command(line).as_deref(), Some("whoami"));
    }

    #[test]
    fn keeps_piped_commands_whole() {
        let line = "date | 1.2.3.4 1 5.6.7.8 22 | cat /etc/passwd | head -n 3";
        assert_eq!(extract_command(line).as_deref(), Some("cat /etc/passwd | head -n 3"));
    }

    #[test]
    fn ignores_session_headers() {
        assert_eq!(extract_command("=== Session Started: now ==="), None);
        assert_eq!(extract_command("Source: 1.2.3.4 1 5.6.7.8 22"), None);
    }

    #[test]
    fn two_field_line_falls_back_to_last_field() {
        assert_eq!(extract_command("a | b").as_deref(), Some("b"));
    }
}
