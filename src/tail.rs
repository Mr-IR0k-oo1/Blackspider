//! Rotation-aware, bounded byte-offset file follower with atomic state and
//! legacy state migration.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::integrity::sha256_hex;
use crate::storage::{atomic_write, file_dev_ino, list_rotated_files};

pub const TAIL_STATE_VERSION: u32 = 1;
/// Bound per-poll read size so huge log spikes cannot OOM the agent.
pub const MAX_TAIL_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Maximum partial line without `\n` before advancing past a malformed flood.
pub const MAX_PARTIAL_LINE_BYTES: usize = 2 * 1024 * 1024;
const HEADER_SAMPLE_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TailState {
    schema_version: u32,
    offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ino: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    header_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    header_hash: Option<String>,
}

impl Default for TailState {
    fn default() -> Self {
        Self {
            schema_version: TAIL_STATE_VERSION,
            offset: 0,
            dev: None,
            ino: None,
            header_len: None,
            header_hash: None,
        }
    }
}

pub struct Tailer {
    path: PathBuf,
    tail_state: TailState,
    state_path: Option<PathBuf>,
    last_truncation: Option<(u64, u64)>,
}

fn read_header_hash(file: &mut File, len: usize) -> io::Result<(usize, String)> {
    let to_read = len.min(HEADER_SAMPLE_BYTES);
    file.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; to_read];
    let mut total = 0usize;
    while total < to_read {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    buf.truncate(total);
    Ok((total, sha256_hex(&buf)))
}

fn parse_persisted_state(raw: &str, state_path: &Path) -> TailState {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return TailState::default();
    }
    if let Ok(parsed) = serde_json::from_str::<TailState>(trimmed)
        && parsed.schema_version == TAIL_STATE_VERSION
    {
        return parsed;
    }
    // Migrate legacy bare integer offset files seamlessly.
    if let Ok(offset) = trimmed.parse::<u64>() {
        return TailState {
            schema_version: TAIL_STATE_VERSION,
            offset,
            dev: None,
            ino: None,
            header_len: None,
            header_hash: None,
        };
    }
    eprintln!(
        "[tail] corrupt state file {}, recovering from offset 0",
        state_path.display()
    );
    TailState::default()
}

impl Tailer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            tail_state: TailState::default(),
            state_path: None,
            last_truncation: None,
        }
    }

    /// Resumes from the offset/identity saved in `state` (0 if none),
    /// migrating legacy integer `.offset` files automatically.
    pub fn with_state(path: impl Into<PathBuf>, state: impl Into<PathBuf>) -> io::Result<Self> {
        let state_path = state.into();
        let tail_state = match fs::read_to_string(&state_path) {
            Ok(s) => parse_persisted_state(&s, &state_path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => TailState::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: path.into(),
            tail_state,
            state_path: Some(state_path),
            last_truncation: None,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn offset(&self) -> u64 {
        self.tail_state.offset
    }

    /// Returns `(previous_offset, new_len)` if the active file shrank/truncated
    /// in place since the previous read.
    pub fn take_truncation_event(&mut self) -> Option<(u64, u64)> {
        self.last_truncation.take()
    }

    /// Atomically saves the current offset and file identity (`sync_all` + `rename`).
    pub fn commit(&self) -> io::Result<()> {
        let Some(state_path) = &self.state_path else {
            return Ok(());
        };
        let bytes = serde_json::to_vec(&self.tail_state)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        atomic_write(state_path, &bytes)
    }

    fn find_rotated_match(&self) -> io::Result<Option<PathBuf>> {
        let rotated = list_rotated_files(&self.path)?;
        if rotated.is_empty() {
            return Ok(None);
        }
        if let (Some(want_dev), Some(want_ino)) = (self.tail_state.dev, self.tail_state.ino)
            && let Some(found) = rotated
                .iter()
                .find(|r| r.dev == Some(want_dev) && r.ino == Some(want_ino))
        {
            return Ok(Some(found.path.clone()));
        }
        if let (Some(hlen), Some(hhash)) = (self.tail_state.header_len, &self.tail_state.header_hash)
            && hlen > 0
        {
            for r in rotated.iter().rev() {
                if r.bytes < hlen as u64 {
                    continue;
                }
                if let Ok(mut f) = File::open(&r.path)
                    && let Ok((actual_len, actual_hash)) = read_header_hash(&mut f, hlen)
                    && actual_len == hlen
                    && &actual_hash == hhash
                {
                    return Ok(Some(r.path.clone()));
                }
            }
        }
        Ok(None)
    }

    fn read_chunk_from(&mut self, file: &mut File, file_len: u64) -> io::Result<(Vec<String>, bool)> {
        if file_len <= self.tail_state.offset {
            return Ok((Vec::new(), false));
        }
        file.seek(SeekFrom::Start(self.tail_state.offset))?;
        let to_read = (file_len - self.tail_state.offset).min(MAX_TAIL_BATCH_BYTES as u64) as usize;
        let mut buf = vec![0u8; to_read];
        let mut read_total = 0usize;
        while read_total < to_read {
            let n = file.read(&mut buf[read_total..])?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        buf.truncate(read_total);

        if let Some(last_newline) = buf.iter().rposition(|&b| b == b'\n') {
            let complete = &buf[..=last_newline];
            self.tail_state.offset += complete.len() as u64;
            let lines = String::from_utf8_lossy(complete)
                .lines()
                .map(str::to_owned)
                .collect();
            let more_remaining = self.tail_state.offset < file_len;
            return Ok((lines, more_remaining));
        }

        if buf.len() >= MAX_PARTIAL_LINE_BYTES {
            eprintln!(
                "[tail] skipping oversized line (> {} bytes) without newline in {}",
                MAX_PARTIAL_LINE_BYTES,
                self.path.display()
            );
            self.tail_state.offset += buf.len() as u64;
            let more_remaining = self.tail_state.offset < file_len;
            return Ok((Vec::new(), more_remaining));
        }

        Ok((Vec::new(), false))
    }

    fn detect_rotation(&self, file: &mut File, cur_len: u64, cur_dev: Option<u64>, cur_ino: Option<u64>) -> io::Result<bool> {
        if let (Some(old_dev), Some(old_ino), Some(c_dev), Some(c_ino)) =
            (self.tail_state.dev, self.tail_state.ino, cur_dev, cur_ino)
        {
            return Ok(old_dev != c_dev || old_ino != c_ino);
        }
        if let (Some(hlen), Some(hhash)) = (self.tail_state.header_len, &self.tail_state.header_hash)
            && hlen > 0
            && cur_len >= hlen as u64
        {
            let (actual_len, actual_hash) = read_header_hash(file, hlen)?;
            if actual_len == hlen && &actual_hash != hhash {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns lines appended since the last call, draining rotated archives
    /// before switching to newly rotated active files.
    pub fn read_new_lines(&mut self) -> io::Result<Vec<String>> {
        let mut active = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let meta = active.metadata()?;
        let cur_len = meta.len();
        let (cur_dev, cur_ino) = file_dev_ino(&meta);

        // If the active file was replaced/rotated, drain any unread tail from the rotated sibling first.
        if self.detect_rotation(&mut active, cur_len, cur_dev, cur_ino)? {
            let mut out = Vec::new();
            let mut still_draining = false;
            if let Some(rot_path) = self.find_rotated_match()?
                && let Ok(mut rot_file) = File::open(&rot_path)
                && let Ok(rot_meta) = rot_file.metadata()
            {
                let (rot_lines, more) = self.read_chunk_from(&mut rot_file, rot_meta.len())?;
                out.extend(rot_lines);
                still_draining = more;
            }
            if still_draining {
                return Ok(out);
            }
            // Switched cleanly to the new active file.
            self.tail_state.offset = 0;
            self.tail_state.dev = cur_dev;
            self.tail_state.ino = cur_ino;
            self.tail_state.header_len = None;
            self.tail_state.header_hash = None;

            if cur_len > 0 {
                let sample = (cur_len as usize).min(HEADER_SAMPLE_BYTES);
                let (hlen, hhash) = read_header_hash(&mut active, sample)?;
                self.tail_state.header_len = Some(hlen);
                self.tail_state.header_hash = Some(hhash);
                let (new_lines, _) = self.read_chunk_from(&mut active, cur_len)?;
                out.extend(new_lines);
            }
            return Ok(out);
        }

        // Same file identity, but shrank in place -> truncated.
        if cur_len < self.tail_state.offset {
            eprintln!(
                "[tail] file {} shrank ({} -> {} bytes); resetting offset to 0",
                self.path.display(),
                self.tail_state.offset,
                cur_len
            );
            self.last_truncation = Some((self.tail_state.offset, cur_len));
            self.tail_state.offset = 0;
            self.tail_state.header_len = None;
            self.tail_state.header_hash = None;
        }

        // Refresh identity/header sample up to HEADER_SAMPLE_BYTES.
        self.tail_state.dev = cur_dev;
        self.tail_state.ino = cur_ino;
        if cur_len > 0 && self.tail_state.header_len.unwrap_or(0) < HEADER_SAMPLE_BYTES {
            let sample = (cur_len as usize).min(HEADER_SAMPLE_BYTES);
            let (hlen, hhash) = read_header_hash(&mut active, sample)?;
            self.tail_state.header_len = Some(hlen);
            self.tail_state.header_hash = Some(hhash);
        }

        let (lines, _) = self.read_chunk_from(&mut active, cur_len)?;
        Ok(lines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::rotate_file;
    use std::io::Write;

    #[test]
    fn missing_file_yields_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut t = Tailer::new(dir.path().join("nope.log"));
        assert!(t.read_new_lines().unwrap().is_empty());
    }

    #[test]
    fn reads_only_new_complete_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        let mut f = File::create(&path).unwrap();
        let mut t = Tailer::new(&path);

        write!(f, "one\ntwo\npart").unwrap();
        assert_eq!(t.read_new_lines().unwrap(), vec!["one", "two"]);

        write!(f, "ial\nthree\n").unwrap();
        assert_eq!(t.read_new_lines().unwrap(), vec!["partial", "three"]);
        assert!(t.read_new_lines().unwrap().is_empty());
    }

    #[test]
    fn restarts_and_flags_after_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        std::fs::write(&path, "aaaa\nbbbb\n").unwrap();
        let mut t = Tailer::new(&path);
        assert_eq!(t.read_new_lines().unwrap().len(), 2);

        std::fs::write(&path, "c\n").unwrap();
        assert_eq!(t.read_new_lines().unwrap(), vec!["c"]);
        assert_eq!(t.take_truncation_event(), Some((10, 2)));
    }

    #[test]
    fn resumes_from_committed_offset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        let state = dir.path().join("state").join("a.offset");
        std::fs::write(&path, "one\ntwo\n").unwrap();

        let mut t = Tailer::with_state(&path, &state).unwrap();
        assert_eq!(t.read_new_lines().unwrap(), vec!["one", "two"]);
        t.commit().unwrap();

        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"three\n").unwrap();
        let mut resumed = Tailer::with_state(&path, &state).unwrap();
        assert_eq!(resumed.offset(), 8);
        assert_eq!(resumed.read_new_lines().unwrap(), vec!["three"]);
    }

    #[test]
    fn uncommitted_lines_are_replayed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        let state = dir.path().join("a.offset");
        std::fs::write(&path, "one\n").unwrap();

        let mut t = Tailer::with_state(&path, &state).unwrap();
        assert_eq!(t.read_new_lines().unwrap(), vec!["one"]);
        // No commit: a restart sees the line again.
        let mut again = Tailer::with_state(&path, &state).unwrap();
        assert_eq!(again.read_new_lines().unwrap(), vec!["one"]);
    }

    #[test]
    fn migrates_legacy_integer_offset_state_and_recovers_from_corrupt_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let state = dir.path().join("events.offset");
        std::fs::write(&path, "alpha\nbeta\ngamma\n").unwrap();
        // Legacy format was just a bare integer byte offset.
        std::fs::write(&state, "6\n").unwrap();

        let mut t = Tailer::with_state(&path, &state).unwrap();
        assert_eq!(t.offset(), 6);
        assert_eq!(t.read_new_lines().unwrap(), vec!["beta", "gamma"]);
        t.commit().unwrap();

        let saved = std::fs::read_to_string(&state).unwrap();
        assert!(saved.contains("\"schema_version\":1"), "expected migrated JSON state, got {saved}");

        // Corrupt state file recovers cleanly from 0 instead of failing.
        std::fs::write(&state, "{not-valid").unwrap();
        let mut recovered = Tailer::with_state(&path, &state).unwrap();
        assert_eq!(recovered.offset(), 0);
        assert_eq!(recovered.read_new_lines().unwrap(), vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn drains_rotated_archive_and_continues_on_new_active_file_even_when_new_exceeds_old_offset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let state = dir.path().join("events.offset");
        std::fs::write(&path, "first\n").unwrap();

        let mut t = Tailer::with_state(&path, &state).unwrap();
        assert_eq!(t.read_new_lines().unwrap(), vec!["first"]);
        t.commit().unwrap();

        // Append before rotation, rotate, then write MORE bytes to the new active file than old offset.
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"tail-before-rot\n").unwrap();
        rotate_file(&path, None, None, None).unwrap();
        std::fs::write(&path, "new-file-line-1\nnew-file-line-2\n").unwrap();

        let got = t.read_new_lines().unwrap();
        assert_eq!(got, vec!["tail-before-rot", "new-file-line-1", "new-file-line-2"]);
        t.commit().unwrap();
        assert!(t.read_new_lines().unwrap().is_empty());
    }
}
