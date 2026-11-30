//! Byte-offset file follower.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct Tailer {
    path: PathBuf,
    offset: u64,
}

impl Tailer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), offset: 0 }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns lines appended since the last call. A missing file yields nothing.
    ///
    /// A trailing line without `\n` is left for the
    /// next poll, so a line the writer is still flushing is never split in two.
    /// If the file shrank (rotated or truncated), reading restarts at byte 0.
    pub fn read_new_lines(&mut self) -> io::Result<Vec<String>> {
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };

        if file.metadata()?.len() < self.offset {
            self.offset = 0;
        }
        file.seek(SeekFrom::Start(self.offset))?;

        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;

        let Some(last_newline) = buf.iter().rposition(|&b| b == b'\n') else {
            return Ok(Vec::new());
        };
        let complete = &buf[..=last_newline];
        self.offset += complete.len() as u64;

        Ok(String::from_utf8_lossy(complete)
            .lines()
            .map(str::to_owned)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn restarts_after_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        std::fs::write(&path, "aaaa\nbbbb\n").unwrap();
        let mut t = Tailer::new(&path);
        assert_eq!(t.read_new_lines().unwrap().len(), 2);

        std::fs::write(&path, "c\n").unwrap();
        assert_eq!(t.read_new_lines().unwrap(), vec!["c"]);
    }
}
