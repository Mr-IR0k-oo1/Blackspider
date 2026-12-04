//! Root-owned `/dev/log` syslog receiver for `sshd` inside the honeypot.
//!
//! Receives RFC 3164/5424 datagrams emitted by OpenSSH (`SyslogFacility AUTH`,
//! `LogLevel VERBOSE`), echoes lines to stderr (keeping `docker logs honeypot`
//! functional), and appends parsed versioned JSONL records to `auth.jsonl`
//! (`0640 root:telemetry`) without ever logging plaintext passwords.

#[cfg(any(unix, test))]
use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(any(unix, test))]
use anyhow::Context;
use anyhow::Result;
use blackspider::config::Paths;
#[cfg(any(unix, test))]
use blackspider::config::RetentionConfig;
#[cfg(any(unix, test))]
use blackspider::storage::{atomic_write_with_perms, enforce_retention};

#[cfg(unix)]
const RETENTION_INTERVAL: Duration = Duration::from_secs(2);
#[cfg(any(unix, test))]
const HIGH_WATER_PCT: f64 = 80.0;

#[cfg(unix)]
fn detect_telemetry_gid(auth_log_path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(v) = std::env::var("BLACKSPIDER_TELEMETRY_GID")
        && let Ok(gid) = v.trim().parse::<u32>()
    {
        return Some(gid);
    }
    for candidate in [Some(auth_log_path), auth_log_path.parent()] {
        if let Some(p) = candidate
            && let Ok(meta) = fs::symlink_metadata(p)
            && meta.uid() == 0
            && meta.gid() != 0
        {
            return Some(meta.gid());
        }
    }
    None
}

#[cfg(any(unix, test))]
fn manage_raw_storage(
    log_dir: &Path,
    active_paths: &[&Path],
    status_path: &Path,
    policy: &RetentionConfig,
    telemetry_gid: Option<u32>,
    writes_halted: &mut bool,
    warned_high: &mut bool,
) -> Result<()> {
    let outcome = enforce_retention(
        log_dir,
        active_paths,
        policy,
        policy.raw_max_total_bytes,
        Some(0o640),
        None,
        telemetry_gid,
    )
    .with_context(|| format!("enforcing raw retention in {}", log_dir.display()))?;

    for (stream, name) in &outcome.rotated {
        eprintln!("[auth-logger] rotated raw {stream} -> {name}");
    }
    for (stream, name) in &outcome.pruned {
        eprintln!("[auth-logger] pruned raw {stream} archive {name}");
    }

    if outcome.report.usage_pct >= HIGH_WATER_PCT && !*warned_high {
        eprintln!(
            "[auth-logger] warning: raw telemetry storage at {:.1}% ({} / {} bytes)",
            outcome.report.usage_pct, outcome.report.total_bytes, outcome.report.budget_bytes
        );
        *warned_high = true;
    } else if outcome.report.usage_pct < HIGH_WATER_PCT {
        *warned_high = false;
    }

    if outcome.report.writes_halted && !*writes_halted {
        eprintln!(
            "[auth-logger] raw storage budget exceeded ({} / {} bytes) under halt_writes; halting new auth appends",
            outcome.report.total_bytes, outcome.report.budget_bytes
        );
    } else if !outcome.report.writes_halted && *writes_halted {
        eprintln!("[auth-logger] raw storage below budget; resuming auth appends");
    }
    *writes_halted = outcome.report.writes_halted;

    let json = serde_json::to_vec_pretty(&outcome.report)?;
    atomic_write_with_perms(status_path, &json, Some(0o640), telemetry_gid)
        .with_context(|| format!("writing {}", status_path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn run(socket_path: &Path, paths: &Paths) -> Result<()> {
    use std::io::{ErrorKind, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixDatagram;

    use blackspider::auth::parse_sshd_syslog;
    use blackspider::shell::open_append_no_symlink;

    let auth_log_path = &paths.honeypot_auth;
    let log_dir = auth_log_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(log_dir).with_context(|| format!("creating {}", log_dir.display()))?;

    let telemetry_gid = detect_telemetry_gid(auth_log_path);
    if !auth_log_path.exists() {
        atomic_write_with_perms(auth_log_path, b"", Some(0o640), telemetry_gid)
            .with_context(|| format!("initializing {}", auth_log_path.display()))?;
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
    sock.set_read_timeout(Some(RETENTION_INTERVAL))
        .context("setting syslog socket read timeout")?;

    let policy = RetentionConfig::from_env();
    let status_path = paths.raw_storage_status();
    let active_paths = [
        paths.honeypot_events.as_path(),
        paths.honeypot_syscalls.as_path(),
        auth_log_path.as_path(),
    ];
    let mut writes_halted = false;
    let mut warned_high = false;
    if let Err(e) = manage_raw_storage(
        log_dir,
        &active_paths,
        &status_path,
        &policy,
        telemetry_gid,
        &mut writes_halted,
        &mut warned_high,
    ) {
        eprintln!("[auth-logger] initial retention check failed: {e:#}");
    }
    let mut last_check = Instant::now();

    let mut buf = [0u8; 8192];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((len, _)) => {
                let text = String::from_utf8_lossy(&buf[..len]);
                let trimmed = text.trim_end_matches(['\0', '\r', '\n']);
                if !trimmed.is_empty() {
                    eprintln!("{trimmed}");
                }
                if !writes_halted
                    && let Some(ev) = parse_sshd_syslog(trimmed)
                    && let Ok(mut line) = serde_json::to_string(&ev)
                {
                    line.push('\n');
                    match open_append_no_symlink(auth_log_path) {
                        Ok(mut f) => {
                            if let Err(e) = f.write_all(line.as_bytes()) {
                                eprintln!("[auth-logger] write error on {}: {e}", auth_log_path.display());
                            }
                        }
                        Err(e) => eprintln!("[auth-logger] open error on {}: {e}", auth_log_path.display()),
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => continue,
        }

        if last_check.elapsed() >= RETENTION_INTERVAL {
            if let Err(e) = manage_raw_storage(
                log_dir,
                &active_paths,
                &status_path,
                &policy,
                telemetry_gid,
                &mut writes_halted,
                &mut warned_high,
            ) {
                eprintln!("[auth-logger] retention check failed: {e:#}");
            }
            last_check = Instant::now();
        }
    }
}

#[cfg(not(unix))]
fn run(_socket_path: &Path, _paths: &Paths) -> Result<()> {
    anyhow::bail!("auth-logger is only supported on Unix")
}

fn main() -> Result<()> {
    let mut paths = Paths::from_env();
    if let Some(arg) = std::env::args_os().nth(1) {
        paths.honeypot_auth = std::path::PathBuf::from(arg);
    }
    run(Path::new("/dev/log"), &paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackspider::config::LimitPolicy;
    use blackspider::storage::StorageReport;

    #[test]
    fn raw_storage_management_rotates_and_writes_status_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let events = dir.path().join("events.jsonl");
        let syscalls = dir.path().join("syscalls.jsonl");
        let auth = dir.path().join("auth.jsonl");
        let status = dir.path().join(".storage_status.json");

        fs::write(&events, vec![b'a'; 1500]).unwrap();
        fs::write(&auth, vec![b'b'; 500]).unwrap();

        let policy = RetentionConfig {
            max_file_bytes: 1024,
            max_rotated_files: 3,
            max_age_secs: 3600,
            raw_max_total_bytes: 4096,
            output_max_total_bytes: 4096,
            limit_policy: LimitPolicy::RotateAndPrune,
        };
        let mut halted = false;
        let mut warned = false;
        manage_raw_storage(
            dir.path(),
            &[events.as_path(), syscalls.as_path(), auth.as_path()],
            &status,
            &policy,
            None,
            &mut halted,
            &mut warned,
        )
        .unwrap();

        assert!(!halted);
        assert!(status.exists());
        let report: StorageReport = serde_json::from_str(&fs::read_to_string(&status).unwrap()).unwrap();
        assert_eq!(report.rotated_this_pass, 1);
        assert_eq!(fs::metadata(&events).unwrap().len(), 0);
    }
}
