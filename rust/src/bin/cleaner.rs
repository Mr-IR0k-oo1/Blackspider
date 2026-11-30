//! Tails the honeypot logs and writes clean command/syscall datasets
//! for the intent listener.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

use anyhow::{Context, Result};
use blackspider_agent::cleaner::{decode_if_encoded, extract_command};
use blackspider_agent::config::Paths;
use blackspider_agent::tail::Tailer;

const POLL_INTERVAL: Duration = Duration::from_millis(500);

fn append_lines(path: &Path, lines: &[String]) -> Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let mut out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let mut buf = lines.join("\n");
    buf.push('\n');
    out.write_all(buf.as_bytes())?;
    Ok(())
}

fn main() -> Result<()> {
    let paths = Paths::from_env();
    std::fs::create_dir_all(&paths.output_dir)
        .with_context(|| format!("creating {}", paths.output_dir.display()))?;

    let mut commands = Tailer::new(&paths.honeypot_commands);
    let mut syscalls = Tailer::new(&paths.honeypot_syscalls);

    println!("[+] Command Cleaner Running");

    loop {
        let clean: Vec<String> = commands
            .read_new_lines()?
            .iter()
            .filter_map(|l| extract_command(l))
            .filter(|c| !c.is_empty())
            .map(|c| decode_if_encoded(&c))
            .collect();
        append_lines(&paths.clean_commands(), &clean)?;

        let calls: Vec<String> = syscalls
            .read_new_lines()?
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        append_lines(&paths.clean_syscalls(), &calls)?;

        sleep(POLL_INTERVAL);
    }
}
