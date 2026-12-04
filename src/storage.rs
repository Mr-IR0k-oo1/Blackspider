//! Atomic writes, symlink-safe log rotation, age/size retention, and storage visibility.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{LimitPolicy, RetentionConfig};
use crate::events::now_rfc3339;

pub const STORAGE_SCHEMA_VERSION: u32 = 1;

struct TempGuard(Option<PathBuf>);
impl Drop for TempGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

fn next_unique_suffix() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let millis = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{millis:016}-{seq:04}")
}

/// Atomically writes `data` to `path` via a unique same-directory temp file
/// (`O_CREAT | O_EXCL`), `sync_all`, and `rename`, refusing symlinks.
pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    atomic_write_with_perms(path, data, None, None)
}

pub fn atomic_write_with_perms(
    path: &Path,
    data: &[u8],
    mode: Option<u32>,
    group_gid: Option<u32>,
) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing atomic write over symlink or directory {}", path.display()),
        ));
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let mut created = None;

    for _ in 0..16 {
        let candidate = parent.join(format!(".{name}.tmp.{}.{}", std::process::id(), next_unique_suffix()));
        match OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    let (tmp_path, mut file) = created.ok_or_else(|| {
        io::Error::new(io::ErrorKind::AlreadyExists, "failed to allocate atomic temp file")
    })?;
    let mut guard = TempGuard(Some(tmp_path.clone()));
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);

    apply_unix_perms(&tmp_path, mode, group_gid)?;
    fs::rename(&tmp_path, path)?;
    guard.0 = None;
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn apply_unix_perms(path: &Path, mode: Option<u32>, group_gid: Option<u32>) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, chown};
        if let Some(gid) = group_gid {
            chown(path, None, Some(gid))?;
        }
        if let Some(m) = mode {
            fs::set_permissions(path, fs::Permissions::from_mode(m))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode, group_gid);
    Ok(())
}

fn split_name(file_name: &str) -> (&str, Option<&str>) {
    match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, Some(ext)),
        _ => (file_name, None),
    }
}

fn rotated_filename(active_name: &str, stamp: &str) -> String {
    let (stem, ext) = split_name(active_name);
    match ext {
        Some(ext) => format!("{stem}.{stamp}.{ext}"),
        None => format!("{stem}.{stamp}"),
    }
}

/// Returns `true` if `candidate_name` is a rotated archive of `active_name`
/// (i.e. `<stem>.<digits>-<digits>.<ext>` or `<stem>.<digits>-<digits>`).
pub fn is_rotated_name_of(active_name: &str, candidate_name: &str) -> bool {
    let (stem, ext) = split_name(active_name);
    let inner = match ext {
        Some(ext) => candidate_name
            .strip_prefix(stem)
            .and_then(|s| s.strip_prefix('.'))
            .and_then(|s| s.strip_suffix(ext))
            .and_then(|s| s.strip_suffix('.')),
        None => candidate_name.strip_prefix(stem).and_then(|s| s.strip_prefix('.')),
    };
    let Some(stamp) = inner else { return false };
    let Some((ts, seq)) = stamp.split_once('-') else { return false };
    !ts.is_empty()
        && !seq.is_empty()
        && ts.bytes().all(|b| b.is_ascii_digit())
        && seq.bytes().all(|b| b.is_ascii_digit())
}

#[derive(Debug, Clone)]
pub struct RotatedFile {
    pub path: PathBuf,
    pub stream: String,
    pub name: String,
    pub bytes: u64,
    pub modified: Option<SystemTime>,
    pub dev: Option<u64>,
    pub ino: Option<u64>,
}

pub fn file_dev_ino(meta: &fs::Metadata) -> (Option<u64>, Option<u64>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (Some(meta.dev()), Some(meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (None, None)
    }
}

/// Lists rotated archives for `active_path`, ordered oldest-first.
pub fn list_rotated_files(active_path: &Path) -> io::Result<Vec<RotatedFile>> {
    let parent = active_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(active_name) = active_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(Vec::new());
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        if !is_rotated_name_of(active_name, name_str) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let (dev, ino) = file_dev_ino(&meta);
        out.push(RotatedFile {
            path,
            stream: active_name.to_owned(),
            name: name_str.to_owned(),
            bytes: meta.len(),
            modified: meta.modified().ok(),
            dev,
            ino,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Rotates `active_path` to `<stem>.<ts>-<seq>.<ext>`, creates a fresh active
/// file with `active_mode` / `group_gid`, and updates `rotated_mode` on the archive.
pub fn rotate_file(
    active_path: &Path,
    rotated_mode: Option<u32>,
    active_mode: Option<u32>,
    group_gid: Option<u32>,
) -> io::Result<Option<PathBuf>> {
    let meta = match fs::symlink_metadata(active_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to rotate symlink or non-file {}", active_path.display()),
        ));
    }
    if meta.len() == 0 {
        return Ok(None);
    }

    let parent = active_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let active_name = active_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;

    let mut rotated_path = None;
    for _ in 0..16 {
        let candidate = parent.join(rotated_filename(active_name, &next_unique_suffix()));
        if !candidate.exists() {
            rotated_path = Some(candidate);
            break;
        }
    }
    let rotated_path = rotated_path.ok_or_else(|| {
        io::Error::new(io::ErrorKind::AlreadyExists, "could not allocate unique rotated file name")
    })?;

    // Stage empty replacement first so rename gap is minimal.
    let next_tmp = parent.join(format!(".{active_name}.next.{}.{}", std::process::id(), next_unique_suffix()));
    let mut guard = TempGuard(Some(next_tmp.clone()));
    OpenOptions::new().write(true).create_new(true).open(&next_tmp)?;
    #[cfg(unix)]
    let effective_active_mode = active_mode.or_else(|| {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o7777)
    });
    #[cfg(not(unix))]
    let effective_active_mode = active_mode;
    apply_unix_perms(&next_tmp, effective_active_mode, group_gid)?;

    fs::rename(active_path, &rotated_path)?;
    if let Err(e) = fs::rename(&next_tmp, active_path) {
        // Attempt rollback if placing fresh active file failed.
        let _ = fs::rename(&rotated_path, active_path);
        return Err(e);
    }
    guard.0 = None;
    let _ = apply_unix_perms(&rotated_path, rotated_mode, group_gid);

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(Some(rotated_path))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamUsage {
    pub stream: String,
    pub active_bytes: u64,
    pub rotated_bytes: u64,
    pub rotated_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageReport {
    pub schema_version: u32,
    pub ts: String,
    pub dir: String,
    pub total_bytes: u64,
    pub budget_bytes: u64,
    pub usage_pct: f64,
    pub limit_policy: LimitPolicy,
    pub limit_reached: bool,
    pub writes_halted: bool,
    pub rotated_this_pass: usize,
    pub pruned_this_pass: usize,
    pub streams: Vec<StreamUsage>,
}

#[derive(Debug)]
pub struct RetentionOutcome {
    pub report: StorageReport,
    /// `(stream_name, rotated_filename)`
    pub rotated: Vec<(String, String)>,
    /// `(stream_name, pruned_filename)`
    pub pruned: Vec<(String, String)>,
}

pub fn directory_file_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter_map(|e| fs::symlink_metadata(e.path()).ok())
        .filter(|m| m.is_file() && !m.file_type().is_symlink())
        .map(|m| m.len())
        .sum()
}

pub fn enforce_retention(
    dir: &Path,
    active_paths: &[&Path],
    policy: &RetentionConfig,
    budget_bytes: u64,
    rotated_mode: Option<u32>,
    active_mode: Option<u32>,
    group_gid: Option<u32>,
) -> io::Result<RetentionOutcome> {
    fs::create_dir_all(dir)?;
    let now = SystemTime::now();
    let mut rotated = Vec::new();
    let mut pruned = Vec::new();

    // 1. Rotate active files exceeding max_file_bytes.
    for &path in active_paths {
        let Ok(meta) = fs::symlink_metadata(path) else { continue };
        if !meta.file_type().is_symlink() && meta.is_file() && meta.len() >= policy.max_file_bytes
            && let Some(rot) = rotate_file(path, rotated_mode, active_mode, group_gid)?
            && let (Some(stream), Some(rot_name)) = (
                path.file_name().and_then(|n| n.to_str()),
                rot.file_name().and_then(|n| n.to_str()),
            )
        {
            rotated.push((stream.to_owned(), rot_name.to_owned()));
        }
    }

    // 2. Age & per-stream count retention on rotated archives.
    let mut all_rotated = Vec::new();
    for &path in active_paths {
        let mut files = list_rotated_files(path)?;
        // Prune expired files first.
        if policy.max_age_secs > 0 {
            let max_age = Duration::from_secs(policy.max_age_secs);
            let mut kept = Vec::with_capacity(files.len());
            for f in files {
                let expired = f
                    .modified
                    .and_then(|m| now.duration_since(m).ok())
                    .is_some_and(|age| age > max_age);
                if expired && fs::remove_file(&f.path).is_ok() {
                    pruned.push((f.stream, f.name));
                } else {
                    kept.push(f);
                }
            }
            files = kept;
        }
        // Prune excess rotated generations (oldest-first).
        while files.len() > policy.max_rotated_files {
            let oldest = files.remove(0);
            if fs::remove_file(&oldest.path).is_ok() {
                pruned.push((oldest.stream, oldest.name));
            }
        }
        all_rotated.extend(files);
    }

    // 3. Enforce total directory byte budget across all streams.
    all_rotated.sort_by(|a, b| a.name.cmp(&b.name));
    let mut total_bytes = directory_file_bytes(dir);
    while total_bytes > budget_bytes && !all_rotated.is_empty() {
        let oldest = all_rotated.remove(0);
        if fs::remove_file(&oldest.path).is_ok() {
            total_bytes = total_bytes.saturating_sub(oldest.bytes);
            pruned.push((oldest.stream, oldest.name));
        }
    }

    let mut writes_halted = false;
    if total_bytes > budget_bytes {
        match policy.limit_policy {
            LimitPolicy::RotateAndPrune => {
                // Force-rotate largest active files to bring disk under budget.
                let mut active_by_size: Vec<(&Path, u64)> = active_paths
                    .iter()
                    .filter_map(|&p| {
                        fs::symlink_metadata(p)
                            .ok()
                            .filter(|m| m.is_file() && !m.file_type().is_symlink() && m.len() > 0)
                            .map(|m| (p, m.len()))
                    })
                    .collect();
                active_by_size.sort_by_key(|a| std::cmp::Reverse(a.1));
                for (path, _) in active_by_size {
                    if total_bytes <= budget_bytes {
                        break;
                    }
                    if let Some(rot) = rotate_file(path, rotated_mode, active_mode, group_gid)?
                        && let (Some(stream), Some(rot_name)) = (
                            path.file_name().and_then(|n| n.to_str()),
                            rot.file_name().and_then(|n| n.to_str()),
                        )
                    {
                        let rot_len = fs::metadata(&rot).map(|m| m.len()).unwrap_or(0);
                        rotated.push((stream.to_owned(), rot_name.to_owned()));
                        if fs::remove_file(&rot).is_ok() {
                            total_bytes = total_bytes.saturating_sub(rot_len);
                            pruned.push((stream.to_owned(), rot_name.to_owned()));
                        }
                    }
                }
            }
            LimitPolicy::HaltWrites => {
                writes_halted = true;
            }
        }
    }

    total_bytes = directory_file_bytes(dir);
    let mut streams = Vec::with_capacity(active_paths.len());
    for &path in active_paths {
        let stream = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_owned();
        let active_bytes = fs::symlink_metadata(path)
            .ok()
            .filter(|m| m.is_file() && !m.file_type().is_symlink())
            .map_or(0, |m| m.len());
        let rots = list_rotated_files(path)?;
        let rotated_bytes = rots.iter().map(|r| r.bytes).sum();
        streams.push(StreamUsage {
            stream,
            active_bytes,
            rotated_bytes,
            rotated_count: rots.len(),
        });
    }

    let usage_pct = if budget_bytes == 0 {
        100.0
    } else {
        ((total_bytes as f64 / budget_bytes as f64) * 1000.0).round() / 10.0
    };

    Ok(RetentionOutcome {
        report: StorageReport {
            schema_version: STORAGE_SCHEMA_VERSION,
            ts: now_rfc3339(),
            dir: dir.display().to_string(),
            total_bytes,
            budget_bytes,
            usage_pct,
            limit_policy: policy.limit_policy,
            limit_reached: total_bytes >= budget_bytes,
            writes_halted,
            rotated_this_pass: rotated.len(),
            pruned_this_pass: pruned.len(),
            streams,
        },
        rotated,
        pruned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_content_and_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("state.json");
        atomic_write(&p, b"first").unwrap();
        atomic_write(&p, b"second").unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "second");

        // Directory at target must fail safely.
        let sub = dir.path().join("dir");
        fs::create_dir(&sub).unwrap();
        assert!(atomic_write(&sub, b"x").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let victim = dir.path().join("victim");
            fs::write(&victim, "keep").unwrap();
            let link = dir.path().join("link");
            symlink(&victim, &link).unwrap();
            assert!(atomic_write(&link, b"overwrite").is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        }
    }

    #[test]
    fn rotates_oversized_file_and_enforces_count_and_budget() {
        let dir = tempfile::tempdir().unwrap();
        let events = dir.path().join("events.jsonl");
        let syscalls = dir.path().join("syscalls.jsonl");

        let policy = RetentionConfig {
            max_file_bytes: 50,
            max_rotated_files: 2,
            max_age_secs: 3600,
            raw_max_total_bytes: 120,
            output_max_total_bytes: 120,
            limit_policy: LimitPolicy::RotateAndPrune,
        };

        for i in 0..4 {
            fs::write(&events, format!("{:060}\n", i)).unwrap();
            let out = enforce_retention(
                dir.path(),
                &[events.as_path(), syscalls.as_path()],
                &policy,
                120,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(!out.rotated.is_empty());
        }

        let remaining = list_rotated_files(&events).unwrap();
        assert!(remaining.len() <= 2, "kept {} archives", remaining.len());
        assert!(directory_file_bytes(dir.path()) <= 120);
        assert!(events.exists());
    }

    #[test]
    fn halt_writes_policy_flags_writes_halted_without_deleting_active_data() {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("events.jsonl");
        fs::write(&active, vec![b'x'; 200]).unwrap();

        let policy = RetentionConfig {
            max_file_bytes: 1000,
            max_rotated_files: 5,
            max_age_secs: 3600,
            raw_max_total_bytes: 100,
            output_max_total_bytes: 100,
            limit_policy: LimitPolicy::HaltWrites,
        };

        let out = enforce_retention(dir.path(), &[active.as_path()], &policy, 100, None, None, None).unwrap();
        assert!(out.report.limit_reached);
        assert!(out.report.writes_halted);
        assert_eq!(fs::metadata(&active).unwrap().len(), 200);
    }
}
