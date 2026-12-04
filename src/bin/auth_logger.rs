//! Root-owned `/dev/log` syslog receiver for `sshd` inside the honeypot.
//!
//! Receives RFC 3164/5424 datagrams emitted by OpenSSH (`SyslogFacility AUTH`,
//! `LogLevel VERBOSE`), echoes lines to stderr (keeping `docker logs honeypot`
//! functional), and appends parsed versioned JSONL records to `auth.jsonl`
//! (`0640 root:telemetry`) without ever logging plaintext passwords.

use std::path::Path;

use anyhow::Result;

#[cfg(unix)]
fn run(socket_path: &Path, auth_log_path: &Path) -> Result<()> {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixDatagram;

    use anyhow::Context;
    use blackspider::auth::parse_sshd_syslog;

    if let Some(parent) = auth_log_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }

    // Bind a temp path, restrict to 0660 root:root (preventing `deploy` from
    // spoofing `/dev/log`), then atomically rename into `/dev/log`.
    let tmp_sock = socket_path.with_extension("tmp");
    let _ = fs::remove_file(&tmp_sock);
    let sock = UnixDatagram::bind(&tmp_sock)
        .with_context(|| format!("binding syslog socket {}", tmp_sock.display()))?;
    fs::set_permissions(&tmp_sock, fs::Permissions::from_mode(0o660))
        .with_context(|| format!("chmod 0660 on {}", tmp_sock.display()))?;
    fs::rename(&tmp_sock, socket_path)
        .with_context(|| format!("activating {}", socket_path.display()))?;

    let mut buf = [0u8; 8192];
    loop {
        let Ok((len, _)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let text = String::from_utf8_lossy(&buf[..len]);
        let trimmed = text.trim_end_matches(['\0', '\r', '\n']);
        if !trimmed.is_empty() {
            eprintln!("{trimmed}");
        }
        if let Some(ev) = parse_sshd_syslog(trimmed)
            && let Ok(mut line) = serde_json::to_string(&ev)
        {
            line.push('\n');
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(auth_log_path) {
                let _ = f.write_all(line.as_bytes());
            }
        }
    }
}

#[cfg(not(unix))]
fn run(_socket_path: &Path, _auth_log_path: &Path) -> Result<()> {
    anyhow::bail!("auth-logger is only supported on Unix")
}

fn main() -> Result<()> {
    let paths = blackspider::config::Paths::from_env();
    let log_path = std::env::args_os()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or(paths.honeypot_auth);
    run(Path::new("/dev/log"), &log_path)
}
