//! Tamper-evident hash-chained batch manifest and verification (SHA-256 / HMAC-SHA256).
//!
//! Uses a self-contained FIPS 180-4 SHA-256 implementation so both `fake-shell` /
//! `auth-logger` (`--no-default-features`) and `blackspider` work offline with no
//! extra crate dependencies.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::events::now_rfc3339;
use crate::shell::open_append_no_symlink;
use crate::storage::atomic_write;

pub const INTEGRITY_SCHEMA_VERSION: u32 = 1;
pub const GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Standard FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() + 8) % 64 != 0 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (acc, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *acc = acc.wrapping_add(val);
        }
    }

    let mut out = [0u8; 32];
    for (slot, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *slot = word.to_be_bytes();
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        block_key[..32].copy_from_slice(&sha256(key));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Vec::with_capacity(64 + msg.len());
    let mut opad = Vec::with_capacity(64 + 32);
    for b in block_key {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5c);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256(&ipad);
    opad.extend_from_slice(&inner);
    sha256_hex(&opad)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Constant-time string comparison for MAC verification.
fn ct_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestKind {
    Batch,
    Rotation,
    Prune,
    TruncationDetected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub schema_version: u32,
    pub seq: u64,
    pub ts: String,
    pub kind: ManifestKind,
    pub stream: String,
    pub file: String,
    pub byte_start: u64,
    pub byte_end: u64,
    pub line_count: usize,
    pub batch_sha256: String,
    pub prev_chain_hash: String,
    pub chain_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerState {
    schema_version: u32,
    next_seq: u64,
    last_chain_hash: String,
}

impl Default for LedgerState {
    fn default() -> Self {
        Self {
            schema_version: INTEGRITY_SCHEMA_VERSION,
            next_seq: 0,
            last_chain_hash: GENESIS_CHAIN_HASH.to_owned(),
        }
    }
}

fn compute_entry_chain_hash(entry: &ManifestEntry) -> String {
    let kind_str = match entry.kind {
        ManifestKind::Batch => "batch",
        ManifestKind::Rotation => "rotation",
        ManifestKind::Prune => "prune",
        ManifestKind::TruncationDetected => "truncation_detected",
    };
    let canonical = format!(
        "v{INTEGRITY_SCHEMA_VERSION}|{}|{}|{kind_str}|{}|{}|{}|{}|{}|{}|{}",
        entry.seq,
        entry.ts,
        entry.stream,
        entry.file,
        entry.byte_start,
        entry.byte_end,
        entry.line_count,
        entry.batch_sha256,
        entry.prev_chain_hash,
    );
    sha256_hex(canonical.as_bytes())
}

/// Reads optional HMAC integrity key from `BLACKSPIDER_INTEGRITY_KEY_FILE` or
/// `BLACKSPIDER_INTEGRITY_KEY`.
pub fn load_integrity_key_from_env() -> Option<Vec<u8>> {
    if let Some(path) = std::env::var_os("BLACKSPIDER_INTEGRITY_KEY_FILE")
        && let Ok(bytes) = fs::read(path)
    {
        let trimmed = bytes.trim_ascii();
        if !trimmed.is_empty() {
            return Some(trimmed.to_vec());
        }
    }
    if let Ok(val) = std::env::var("BLACKSPIDER_INTEGRITY_KEY") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.as_bytes().to_vec());
        }
    }
    None
}

/// Append-only hash-chained manifest writer with crash recovery against `.state/integrity.json`.
pub struct IntegrityLedger {
    manifest_path: PathBuf,
    state_path: PathBuf,
    state: LedgerState,
    hmac_key: Option<Vec<u8>>,
}

impl IntegrityLedger {
    pub fn open(
        manifest_path: impl Into<PathBuf>,
        state_path: impl Into<PathBuf>,
        hmac_key: Option<Vec<u8>>,
    ) -> Result<Self> {
        let manifest_path = manifest_path.into();
        let state_path = state_path.into();

        let mut state = match fs::read_to_string(&state_path) {
            Ok(s) => serde_json::from_str::<LedgerState>(&s).unwrap_or_else(|e| {
                eprintln!("[integrity] corrupt state file {}, recovering from manifest: {e}", state_path.display());
                LedgerState::default()
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => LedgerState::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", state_path.display())),
        };

        // Reconcile against manifest_path in case a previous process crashed after
        // appending to manifest_path but before updating state_path.
        if let Ok(file) = File::open(&manifest_path) {
            let reader = BufReader::new(file);
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(entry) = serde_json::from_str::<ManifestEntry>(&line)
                    && entry.schema_version == INTEGRITY_SCHEMA_VERSION
                    && entry.seq >= state.next_seq
                {
                    state.next_seq = entry.seq + 1;
                    state.last_chain_hash = entry.chain_hash;
                }
            }
        }

        Ok(Self { manifest_path, state_path, state, hmac_key })
    }

    pub fn next_seq(&self) -> u64 {
        self.state.next_seq
    }

    pub fn last_chain_hash(&self) -> &str {
        &self.state.last_chain_hash
    }

    pub fn record_batch(
        &mut self,
        stream: &str,
        file: &str,
        byte_start: u64,
        bytes: &[u8],
        line_count: usize,
    ) -> Result<ManifestEntry> {
        let byte_end = byte_start + bytes.len() as u64;
        self.append_entry(
            ManifestKind::Batch,
            stream,
            file,
            byte_start,
            byte_end,
            line_count,
            sha256_hex(bytes),
        )
    }

    pub fn record_lifecycle_event(
        &mut self,
        kind: ManifestKind,
        stream: &str,
        file: &str,
        detail: &str,
    ) -> Result<ManifestEntry> {
        self.append_entry(
            kind,
            stream,
            file,
            0,
            0,
            0,
            sha256_hex(detail.as_bytes()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_entry(
        &mut self,
        kind: ManifestKind,
        stream: &str,
        file: &str,
        byte_start: u64,
        byte_end: u64,
        line_count: usize,
        batch_sha256: String,
    ) -> Result<ManifestEntry> {
        if let Some(dir) = self.manifest_path.parent() {
            fs::create_dir_all(dir)?;
        }
        let seq = self.state.next_seq;
        let ts = now_rfc3339();
        let prev_chain_hash = self.state.last_chain_hash.clone();

        let mut entry = ManifestEntry {
            schema_version: INTEGRITY_SCHEMA_VERSION,
            seq,
            ts,
            kind,
            stream: stream.to_owned(),
            file: file.to_owned(),
            byte_start,
            byte_end,
            line_count,
            batch_sha256,
            prev_chain_hash,
            chain_hash: String::new(),
            hmac_sha256: None,
        };
        let chain_hash = compute_entry_chain_hash(&entry);
        entry.hmac_sha256 = self
            .hmac_key
            .as_deref()
            .map(|k| hmac_sha256_hex(k, chain_hash.as_bytes()));
        entry.chain_hash = chain_hash.clone();

        let mut line = serde_json::to_string(&entry)?;
        line.push('\n');
        let mut f = open_append_no_symlink(&self.manifest_path)
            .with_context(|| format!("opening manifest {}", self.manifest_path.display()))?;
        f.write_all(line.as_bytes())?;
        let _ = f.sync_data();

        self.state.next_seq = seq + 1;
        self.state.last_chain_hash = chain_hash;
        let state_bytes = serde_json::to_vec(&self.state)?;
        atomic_write(&self.state_path, &state_bytes)
            .with_context(|| format!("saving integrity state {}", self.state_path.display()))?;

        Ok(entry)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationReport {
    pub entries_checked: usize,
    pub batches_verified: usize,
    pub skipped_missing_or_pruned: usize,
    pub first_seq: Option<u64>,
    pub starts_from_genesis: bool,
    pub last_chain_hash: String,
}

/// Verifies every hash-chain link, optional HMAC tag, and retained file byte range
/// across any retained rotated manifest archives plus `manifest_path`.
pub fn verify_manifest(
    output_dir: &Path,
    manifest_path: &Path,
    hmac_key: Option<&[u8]>,
) -> Result<VerificationReport> {
    let mut manifest_files: Vec<PathBuf> = crate::storage::list_rotated_files(manifest_path)?
        .into_iter()
        .map(|r| r.path)
        .collect();
    if manifest_path.exists() || manifest_files.is_empty() {
        manifest_files.push(manifest_path.to_path_buf());
    }

    let mut expected_seq: Option<u64> = None;
    let mut first_seq: Option<u64> = None;
    let mut expected_prev = GENESIS_CHAIN_HASH.to_owned();
    let mut entries_checked = 0usize;
    let mut batches_verified = 0usize;
    let mut skipped_missing_or_pruned = 0usize;

    // Collect entries first so we know which active file names were subsequently rotated to another name.
    let mut entries = Vec::new();
    for mpath in &manifest_files {
        let file = File::open(mpath)
            .with_context(|| format!("opening manifest {}", mpath.display()))?;
        let reader = BufReader::new(file);
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.with_context(|| format!("reading {} line {}", mpath.display(), idx + 1))?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: ManifestEntry = serde_json::from_str(&line)
                .with_context(|| format!("malformed manifest JSON in {} line {}", mpath.display(), idx + 1))?;
            if entry.schema_version != INTEGRITY_SCHEMA_VERSION {
                bail!(
                    "unsupported manifest schema_version {} in {} line {}",
                    entry.schema_version,
                    mpath.display(),
                    idx + 1
                );
            }
            match expected_seq {
                None => {
                    first_seq = Some(entry.seq);
                    if entry.seq == 0 && !ct_eq(&entry.prev_chain_hash, GENESIS_CHAIN_HASH) {
                        bail!("manifest chain break at seq 0");
                    }
                    expected_seq = Some(entry.seq + 1);
                }
                Some(want) => {
                    if entry.seq != want {
                        bail!(
                            "manifest sequence gap in {} line {}: expected {}, got {}",
                            mpath.display(),
                            idx + 1,
                            want,
                            entry.seq
                        );
                    }
                    if !ct_eq(&entry.prev_chain_hash, &expected_prev) {
                        bail!("manifest chain break at seq {}", entry.seq);
                    }
                    expected_seq = Some(want + 1);
                }
            }
            let recomputed = compute_entry_chain_hash(&entry);
            if !ct_eq(&entry.chain_hash, &recomputed) {
                bail!("manifest entry {} tampered (chain_hash mismatch)", entry.seq);
            }
            if let Some(key) = hmac_key {
                let Some(ref tag) = entry.hmac_sha256 else {
                    bail!("manifest entry {} missing required hmac_sha256", entry.seq);
                };
                let expected_tag = hmac_sha256_hex(key, entry.chain_hash.as_bytes());
                if !ct_eq(tag, &expected_tag) {
                    bail!("manifest entry {} invalid hmac_sha256", entry.seq);
                }
            }
            expected_prev = entry.chain_hash.clone();
            entries_checked += 1;
            entries.push(entry);
        }
    }

    // Track rotations and prunes so batches written before rotation check the rotated archive if needed.
    let mut pruned_files: HashMap<String, u64> = HashMap::new();
    let mut rotations: Vec<(u64, String, String)> = Vec::new(); // (seq, active_name, rotated_name)
    for e in &entries {
        if e.kind == ManifestKind::Rotation {
            rotations.push((e.seq, e.stream.clone(), e.file.clone()));
        } else if e.kind == ManifestKind::Prune {
            pruned_files.insert(e.file.clone(), e.seq);
        }
    }

    for entry in &entries {
        if entry.kind != ManifestKind::Batch || entry.stream.starts_with("raw:") {
            continue;
        }
        // Find the file holding this batch: either rotated later (if a Rotation happened after entry.seq) or active.
        let target_name = rotations
            .iter()
            .find(|(rot_seq, stream, _)| *rot_seq > entry.seq && stream == &entry.stream)
            .map(|(_, _, rot_file)| rot_file.as_str())
            .unwrap_or(entry.file.as_str());

        if let Some(&prune_seq) = pruned_files.get(target_name)
            && prune_seq > entry.seq
        {
            skipped_missing_or_pruned += 1;
            continue;
        }

        let target_path = output_dir.join(target_name);
        if !target_path.exists() {
            bail!("missing unpruned telemetry file {} for manifest seq {}", target_path.display(), entry.seq);
        }
        let mut f = File::open(&target_path)?;
        let len = f.metadata()?.len();
        if len < entry.byte_end {
            bail!(
                "file {} truncated or altered: expected at least {} bytes for seq {}, found {}",
                target_path.display(),
                entry.byte_end,
                entry.seq,
                len
            );
        }
        let batch_len = (entry.byte_end - entry.byte_start) as usize;
        f.seek(SeekFrom::Start(entry.byte_start))?;
        let mut slice = vec![0u8; batch_len];
        f.read_exact(&mut slice)?;
        let actual_sha = sha256_hex(&slice);
        if !ct_eq(&actual_sha, &entry.batch_sha256) {
            bail!(
                "tampering detected in {} [{}-{}) at manifest seq {}",
                target_path.display(),
                entry.byte_start,
                entry.byte_end,
                entry.seq
            );
        }
        batches_verified += 1;
    }

    Ok(VerificationReport {
        entries_checked,
        batches_verified,
        skipped_missing_or_pruned,
        first_seq,
        starts_from_genesis: first_seq == Some(0),
        last_chain_hash: expected_prev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // RFC 4231 Test Case 2
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn verifies_chained_batches_and_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let out_file = dir.path().join("command_telemetry.jsonl");
        let manifest = dir.path().join("integrity_manifest.jsonl");
        let state = dir.path().join(".state").join("integrity.json");
        let key = b"super-secret-agent-key".to_vec();

        let mut ledger = IntegrityLedger::open(&manifest, &state, Some(key.clone())).unwrap();
        let b1 = b"{\"cmd\":\"whoami\"}\n";
        fs::write(&out_file, b1).unwrap();
        ledger.record_batch("command_telemetry.jsonl", "command_telemetry.jsonl", 0, b1, 1).unwrap();

        let b2 = b"{\"cmd\":\"id\"}\n";
        fs::OpenOptions::new().append(true).open(&out_file).unwrap().write_all(b2).unwrap();
        ledger
            .record_batch("command_telemetry.jsonl", "command_telemetry.jsonl", b1.len() as u64, b2, 1)
            .unwrap();

        let report = verify_manifest(dir.path(), &manifest, Some(&key)).unwrap();
        assert_eq!(report.entries_checked, 2);
        assert_eq!(report.batches_verified, 2);

        // Wrong HMAC key must fail.
        assert!(verify_manifest(dir.path(), &manifest, Some(b"wrong-key")).is_err());

        // Altering a single byte in the telemetry file must be detected.
        let mut altered = fs::read(&out_file).unwrap();
        altered[9] = b'X';
        fs::write(&out_file, altered).unwrap();
        let err = verify_manifest(dir.path(), &manifest, Some(&key)).unwrap_err();
        assert!(err.to_string().contains("tampering detected"), "{err:#}");
    }

    #[test]
    fn ledger_recovers_sequence_from_manifest_after_stale_state_crash() {
        let dir = tempfile::tempdir().unwrap();
        let out_file = dir.path().join("auth_events.jsonl");
        let manifest = dir.path().join("integrity_manifest.jsonl");
        let state = dir.path().join(".state").join("integrity.json");

        let mut ledger = IntegrityLedger::open(&manifest, &state, None).unwrap();
        let b1 = b"line1\n";
        fs::write(&out_file, b1).unwrap();
        ledger.record_batch("auth_events.jsonl", "auth_events.jsonl", 0, b1, 1).unwrap();

        // Simulate state rollback/loss while manifest persisted.
        fs::remove_file(&state).unwrap();
        let mut recovered = IntegrityLedger::open(&manifest, &state, None).unwrap();
        assert_eq!(recovered.next_seq(), 1);
        assert_eq!(recovered.last_chain_hash(), ledger.last_chain_hash());

        let b2 = b"line2\n";
        fs::OpenOptions::new().append(true).open(&out_file).unwrap().write_all(b2).unwrap();
        recovered.record_batch("auth_events.jsonl", "auth_events.jsonl", b1.len() as u64, b2, 1).unwrap();
        let report = verify_manifest(dir.path(), &manifest, None).unwrap();
        assert_eq!(report.entries_checked, 2);
        assert_eq!(report.batches_verified, 2);
    }
}
