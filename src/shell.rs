//! The honeypot's login shell.
//!
//! Every command is assigned a durable `command_id` and logged as a `Command`
//! event to `events.jsonl` **before** execution, then run with `/bin/bash -c`
//! under `strace -f`. Trace output is stored as bounded [`TraceEnvelope`] JSONL
//! chunks in `syscalls.jsonl` tagged with `session_id` and `command_id`,
//! followed by a `CommandEnd` lifecycle event capturing timestamps, duration,
//! exit status/signal/execution error, and trace capture status.
//!
//! The honeypot installs this program as `/usr/local/bin/bash`, which is ahead
//! of the real one in `PATH`. Always run the real one as [`REAL_BASH`].

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};

use crate::events::{
    Event, EventKind, SessionMode, TRACE_SCHEMA_VERSION, TraceEnvelope, TraceStatus,
    new_command_id, new_session_id, now_rfc3339, parse_ssh_connection,
};
use crate::persona::{ServerPersona, SessionView, try_simulate_command};

/// Per-command cap on stored trace data; `strace -f` of a busy command can
/// produce hundreds of MB.
pub const MAX_TRACE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum payload bytes packed into a single `TraceEnvelope` JSONL line.
pub const MAX_TRACE_CHUNK_BYTES: usize = 256 * 1024;

pub const REAL_BASH: &str = "/bin/bash";

// ---------------------------------------------------------------- launch

#[derive(Debug, PartialEq, Eq)]
pub enum Launch<'a> {
    /// Login shell with a prompt.
    Interactive,
    /// `ssh host <cmd>`: sshd runs `shell -c <cmd>`.
    Exec(&'a str),
    /// Become the real bash, with the same arguments.
    RealBash,
}

/// Decides what to do from the arguments after the program name. `traced` means
/// a command we are already tracing started us (`bash x.sh`, `curl … | bash`):
/// its syscalls are being recorded, and strace cannot trace a traced process.
pub fn launch_mode(args: &[String], traced: bool) -> Launch<'_> {
    if traced {
        return Launch::RealBash;
    }
    match args {
        [flag, cmd, ..] if flag == "-c" => Launch::Exec(cmd),
        _ if args.iter().all(|a| is_bare_shell_flag(a)) => Launch::Interactive,
        _ => Launch::RealBash,
    }
}

/// Reads `TracerPid` from the contents of `/proc/self/status`.
pub fn is_traced(proc_status: &str) -> bool {
    proc_status
        .lines()
        .find_map(|l| l.strip_prefix("TracerPid:"))
        .is_some_and(|pid| pid.trim() != "0")
}

/// Flags that still leave a shell reading commands from the terminal.
fn is_bare_shell_flag(arg: &str) -> bool {
    matches!(arg, "-i" | "-l" | "--login")
}

// ---------------------------------------------------------------- identity

/// Who and where the shell claims to be, for the prompt.
#[derive(Debug, Clone)]
pub struct Identity {
    pub user: String,
    pub host: String,
    pub home: PathBuf,
}

impl Identity {
    pub fn from_env() -> Self {
        let user = std::env::var("USER")
            .or_else(|_| std::env::var("LOGNAME"))
            .unwrap_or_else(|_| "deploy".into());
        let host = fs::read_to_string("/etc/hostname")
            .ok()
            .map(|h| h.trim().to_owned())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "localhost".into());
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
        // Canonical, so it still matches `cwd` after `cd` resolves symlinks.
        let home = fs::canonicalize(&home).unwrap_or(home);
        Self { user, host, home }
    }

    /// Bash-style prompt: `user@host:~/dir$ ` (`#` for root).
    pub fn prompt(&self, cwd: &Path) -> String {
        let sigil = if self.user == "root" { '#' } else { '$' };
        format!("{}@{}:{}{sigil} ", self.user, self.host, display_dir(cwd, &self.home))
    }
}

/// Shows `cwd` relative to `home` as `~`, like bash's `\w`.
pub fn display_dir(cwd: &Path, home: &Path) -> String {
    match cwd.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
        Ok(rest) if home != Path::new("/") => format!("~/{}", rest.display()),
        _ => cwd.display().to_string(),
    }
}

// ---------------------------------------------------------------- builtins

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Bash,
    Sh,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Builtin<'a> {
    Cd(Option<&'a str>),
    Exit,
    /// A bare `bash` or `sh`.
    Nested(ShellKind),
}

/// Recognises a plain `cd [dir]`, `exit`, `logout`, `bash` or `sh`. Anything
/// with shell syntax (`cd /tmp && ls`) goes to bash unchanged.
pub fn parse_builtin(cmd: &str) -> Option<Builtin<'_>> {
    let cmd = cmd.trim();
    let mut words = cmd.split_whitespace();
    match words.next()? {
        "exit" | "logout" => Some(Builtin::Exit),
        "cd" => {
            if cmd.contains(|c: char| ";&|<>`$(){}*?\"'\\".contains(c)) {
                return None;
            }
            let arg = words.next();
            if words.next().is_some() {
                return None;
            }
            Some(Builtin::Cd(arg))
        }
        "bash" | "/bin/bash" | "/usr/bin/bash" | "/usr/local/bin/bash" => {
            words.all(is_bare_shell_flag).then_some(Builtin::Nested(ShellKind::Bash))
        }
        "sh" | "/bin/sh" | "/usr/bin/sh" => {
            words.all(|w| w != "--login" && is_bare_shell_flag(w)).then_some(Builtin::Nested(ShellKind::Sh))
        }
        _ => None,
    }
}

/// Resolves a `cd` target, or returns bash's error message.
pub fn resolve_cd(arg: Option<&str>, cwd: &Path, home: &Path, prev: Option<&Path>) -> Result<PathBuf, String> {
    let target = match arg {
        None | Some("~") => home.to_path_buf(),
        Some("-") => prev.ok_or("bash: cd: OLDPWD not set")?.to_path_buf(),
        Some(a) => match a.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None => cwd.join(a),
        },
    };
    let shown = arg.unwrap_or("~");
    match fs::metadata(&target) {
        Ok(m) if m.is_dir() => Ok(fs::canonicalize(&target).unwrap_or(target)),
        Ok(_) => Err(format!("bash: cd: {shown}: Not a directory")),
        Err(_) => Err(format!("bash: cd: {shown}: No such file or directory")),
    }
}

// ---------------------------------------------------------------- running

/// Structured result of running one command (infallible so telemetry failures
/// and execution errors are always recorded on `CommandEnd`).
#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub exec_error: Option<String>,
    pub duration_ms: u64,
    pub trace_status: TraceStatus,
    pub trace_bytes: u64,
    pub trace_truncated: bool,
    pub trace_error: Option<String>,
    pub trace_data: Vec<u8>,
}

/// Runs one command in `cwd` and returns its execution + trace outcome.
pub trait Runner {
    fn run(&mut self, command_id: &str, cmd: &str, cwd: &Path) -> RunOutcome;
}

/// The trailing `bash` is `$0`, so errors read `bash: …` and not `/bin/bash: …`.
fn real_bash_args(cmd: &str) -> [&str; 3] {
    ["-c", cmd, "bash"]
}

fn real_bash_command(cmd: &str, cwd: &Path) -> Command {
    let mut command = Command::new(REAL_BASH);
    command.args(real_bash_args(cmd)).current_dir(cwd);
    command
}

fn traced_command(trace: &Path, cmd: &str, cwd: &Path) -> Command {
    let mut command = Command::new("strace");
    command
        .arg("-f")
        .arg("-ttt")
        .arg("-s")
        .arg("256")
        .arg("-o")
        .arg(trace)
        .arg(REAL_BASH)
        .args(real_bash_args(cmd))
        .current_dir(cwd);
    command
}

fn exit_parts(status: ExitStatus) -> (Option<i32>, Option<i32>) {
    #[cfg(unix)]
    let signal = std::os::unix::process::ExitStatusExt::signal(&status);
    #[cfg(not(unix))]
    let signal = None;
    (status.code(), signal)
}

fn random_hex_token() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut bytes = [0u8; 8];
    let got_urandom = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !got_urandom {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos()) as u64;
        let c = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mixed = nanos ^ ((std::process::id() as u64) << 32) ^ c.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        bytes = mixed.to_le_bytes();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.is_file() && b.is_file()
    }
}

/// Ensures `path` is not an attacker-planted symlink before appending.
pub fn open_append_no_symlink(path: &Path) -> io::Result<File> {
    for attempt in 0..5 {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing to write to symlink or non-regular file {}", path.display()),
                    ));
                }
                match OpenOptions::new().append(true).open(path) {
                    Ok(file) => {
                        let opened = file.metadata()?;
                        if !same_file_identity(&meta, &opened) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!("file changed during open: {}", path.display()),
                            ));
                        }
                        return Ok(file);
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound && attempt < 4 => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match OpenOptions::new().create_new(true).append(true).open(path) {
                    Ok(f) => return Ok(f),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                        ) && attempt < 4 =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "concurrent file creation race"))
}

struct TraceFileGuard(Option<PathBuf>);
impl Drop for TraceFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Runs `bash -c <cmd>` under `strace -f` inside a private `0700` temp directory.
pub struct StraceRunner {
    trace_root: PathBuf,
    private_dir: Option<PathBuf>,
}

impl StraceRunner {
    pub fn new(trace_dir: impl Into<PathBuf>) -> Self {
        Self { trace_root: trace_dir.into(), private_dir: None }
    }

    fn ensure_private_dir(&mut self) -> io::Result<PathBuf> {
        if let Some(ref dir) = self.private_dir
            && fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            return Ok(dir.clone());
        }
        for _ in 0..16 {
            let candidate = self.trace_root.join(format!("bs-sess-{}-{}", std::process::id(), random_hex_token()));
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => {
                    self.private_dir = Some(candidate.clone());
                    return Ok(candidate);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "could not create private trace dir"))
    }

    /// Creates a fresh unpredictable trace file per command with `O_CREAT | O_EXCL`
    /// and keeps the open `File` handle so symlinks cannot be swapped in later.
    fn new_trace_file(&mut self, command_id: &str) -> io::Result<(PathBuf, File)> {
        let dir = self.ensure_private_dir()?;
        let safe_id: String = command_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' })
            .collect();
        for _ in 0..16 {
            let path = dir.join(format!("{safe_id}-{}.trace", random_hex_token()));
            match OpenOptions::new().read(true).write(true).create_new(true).open(&path) {
                Ok(file) => return Ok((path, file)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(io::ErrorKind::AlreadyExists, "could not create unique trace file"))
    }
}

impl Drop for StraceRunner {
    fn drop(&mut self) {
        if let Some(dir) = self.private_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

impl Runner for StraceRunner {
    fn run(&mut self, command_id: &str, cmd: &str, cwd: &Path) -> RunOutcome {
        let started = Instant::now();
        let (trace_path, mut trace_file) = match self.new_trace_file(command_id) {
            Ok(pair) => pair,
            Err(e) => {
                // Run the command without masking the trace creation error.
                let fallback = real_bash_command(cmd, cwd).status();
                let duration_ms = started.elapsed().as_millis() as u64;
                let (exit_code, signal, exec_error) = match fallback {
                    Ok(st) => {
                        let (c, s) = exit_parts(st);
                        (c, s, None)
                    }
                    Err(err) => (None, None, Some(err.to_string())),
                };
                return RunOutcome {
                    exit_code,
                    signal,
                    exec_error,
                    duration_ms,
                    trace_status: TraceStatus::Failed,
                    trace_bytes: 0,
                    trace_truncated: false,
                    trace_error: Some(format!("creating trace file failed: {e}")),
                    trace_data: Vec::new(),
                };
            }
        };
        let _guard = TraceFileGuard(Some(trace_path.clone()));

        match traced_command(&trace_path, cmd, cwd).status() {
            Ok(status) => {
                let duration_ms = started.elapsed().as_millis() as u64;
                let (exit_code, signal) = exit_parts(status);

                // Verify the path was not replaced with a symlink or different inode while running.
                let integrity = fs::symlink_metadata(&trace_path).and_then(|path_meta| {
                    if path_meta.file_type().is_symlink() || !path_meta.is_file() {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "trace path replaced by symlink"));
                    }
                    let open_meta = trace_file.metadata()?;
                    if !same_file_identity(&path_meta, &open_meta) {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "trace file inode mismatch"));
                    }
                    Ok(())
                });

                if let Err(e) = integrity {
                    return RunOutcome {
                        exit_code,
                        signal,
                        exec_error: None,
                        duration_ms,
                        trace_status: TraceStatus::Failed,
                        trace_bytes: 0,
                        trace_truncated: false,
                        trace_error: Some(e.to_string()),
                        trace_data: Vec::new(),
                    };
                }

                match read_capped_file(&mut trace_file, MAX_TRACE_BYTES) {
                    Ok((buf, total_bytes, truncated)) => {
                        let trace_status = if truncated {
                            TraceStatus::Truncated
                        } else if buf.is_empty() {
                            TraceStatus::Empty
                        } else {
                            TraceStatus::Captured
                        };
                        RunOutcome {
                            exit_code,
                            signal,
                            exec_error: None,
                            duration_ms,
                            trace_status,
                            trace_bytes: total_bytes,
                            trace_truncated: truncated,
                            trace_error: None,
                            trace_data: buf,
                        }
                    }
                    Err(e) => RunOutcome {
                        exit_code,
                        signal,
                        exec_error: None,
                        duration_ms,
                        trace_status: TraceStatus::Failed,
                        trace_bytes: 0,
                        trace_truncated: false,
                        trace_error: Some(format!("reading trace failed: {e}")),
                        trace_data: Vec::new(),
                    },
                }
            }
            // No strace available: command runs via real bash, and trace_status makes absence explicit.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let fallback = real_bash_command(cmd, cwd).status();
                let duration_ms = started.elapsed().as_millis() as u64;
                let (exit_code, signal, exec_error) = match fallback {
                    Ok(st) => {
                        let (c, s) = exit_parts(st);
                        (c, s, None)
                    }
                    Err(err) => (None, None, Some(err.to_string())),
                };
                RunOutcome {
                    exit_code,
                    signal,
                    exec_error,
                    duration_ms,
                    trace_status: TraceStatus::StraceUnavailable,
                    trace_bytes: 0,
                    trace_truncated: false,
                    trace_error: Some("strace binary not found".into()),
                    trace_data: Vec::new(),
                }
            }
            Err(e) => RunOutcome {
                exit_code: None,
                signal: None,
                exec_error: Some(e.to_string()),
                duration_ms: started.elapsed().as_millis() as u64,
                trace_status: TraceStatus::Failed,
                trace_bytes: 0,
                trace_truncated: false,
                trace_error: Some(format!("spawning strace failed: {e}")),
                trace_data: Vec::new(),
            },
        }
    }
}

/// Reads at most `cap` bytes from an open file, returning `(bytes, total_len, truncated)`.
pub fn read_capped_file(file: &mut File, cap: u64) -> io::Result<(Vec<u8>, u64, bool)> {
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    let mut buf = Vec::with_capacity(len.min(cap) as usize);
    file.take(cap).read_to_end(&mut buf)?;
    let truncated = len > cap;
    if truncated {
        if buf.last() != Some(&b'\n') {
            buf.push(b'\n');
        }
        buf.extend_from_slice(format!("+++ blackspider: trace truncated, {len} bytes total +++\n").as_bytes());
    }
    Ok((buf, len, truncated))
}

/// Reads at most `cap` bytes from `path` (refusing symlinks).
pub fn read_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "refusing symlink trace"));
    }
    let mut file = File::open(path)?;
    let (buf, _, _) = read_capped_file(&mut file, cap)?;
    Ok(buf)
}

/// Splits raw trace bytes into bounded JSONL [`TraceEnvelope`] chunks tagged
/// with `session_id` and `command_id`.
pub fn build_trace_envelopes(
    session_id: &str,
    command_id: &str,
    ts: &str,
    outcome: &RunOutcome,
) -> Vec<TraceEnvelope> {
    if outcome.trace_data.is_empty() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&outcome.trace_data);
    let mut chunks: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut current_bytes = 0usize;

    for raw_line in text.lines() {
        if raw_line.trim().is_empty() {
            continue;
        }
        let line = raw_line.to_owned();
        if !current.is_empty() && current_bytes + line.len() > MAX_TRACE_CHUNK_BYTES {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes += line.len() + 1;
        current.push(line);
    }
    if !current.is_empty() {
        chunks.push(current);
    }

    let total = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(chunk_index, lines)| TraceEnvelope {
            schema_version: TRACE_SCHEMA_VERSION,
            ts: ts.to_owned(),
            session_id: session_id.to_owned(),
            command_id: command_id.to_owned(),
            chunk_index,
            is_final: chunk_index + 1 == total,
            trace_status: outcome.trace_status,
            trace_bytes: outcome.trace_bytes,
            trace_truncated: outcome.trace_truncated,
            lines,
        })
        .collect()
}

// ---------------------------------------------------------------- session

fn append(path: &Path, data: &[u8]) -> Result<()> {
    open_append_no_symlink(path)
        .and_then(|mut f| f.write_all(data))
        .with_context(|| format!("appending to {}", path.display()))
}

/// What to go back to when a nested shell ends.
struct Parent {
    kind: ShellKind,
    cwd: PathBuf,
    prev_dir: Option<PathBuf>,
}

pub struct Shell {
    /// Turn off when stdin is not a terminal, as bash does.
    pub show_prompt: bool,
    events_log: PathBuf,
    syscalls_log: PathBuf,
    identity: Identity,
    persona: ServerPersona,
    session: String,
    src_ip: Option<String>,
    src_port: Option<u16>,
    kind: ShellKind,
    cwd: PathBuf,
    prev_dir: Option<PathBuf>,
    parents: Vec<Parent>,
    commands: usize,
}

impl Shell {
    pub fn new(events_log: PathBuf, syscalls_log: PathBuf, identity: Identity, ssh_connection: &str, cwd: PathBuf) -> Self {
        let (src_ip, src_port) = parse_ssh_connection(ssh_connection);
        Self {
            show_prompt: true,
            events_log,
            syscalls_log,
            identity,
            persona: ServerPersona::default_web_server(),
            session: new_session_id(),
            src_ip,
            src_port,
            kind: ShellKind::Bash,
            cwd,
            prev_dir: None,
            parents: Vec::new(),
            commands: 0,
        }
    }

    pub fn with_persona(mut self, persona: ServerPersona) -> Self {
        self.persona = persona;
        self
    }

    pub fn session_id(&self) -> &str {
        &self.session
    }

    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    fn emit(&self, kind: EventKind) -> Result<()> {
        self.emit_with_ts(&now_rfc3339(), kind)
    }

    fn emit_with_ts(&self, ts: &str, kind: EventKind) -> Result<()> {
        let event = Event {
            schema_version: crate::events::EVENT_SCHEMA_VERSION,
            ts: ts.to_owned(),
            session: self.session.clone(),
            src_ip: self.src_ip.clone(),
            src_port: self.src_port,
            kind,
        };
        let mut line = serde_json::to_string(&event)?;
        line.push('\n');
        append(&self.events_log, line.as_bytes())
    }

    pub fn start(&self, mode: SessionMode) -> Result<()> {
        self.emit(EventKind::SessionStart { user: self.identity.user.clone(), mode })
    }

    pub fn end(&self) -> Result<()> {
        self.emit(EventKind::SessionEnd { commands: self.commands })
    }

    fn prompt(&self) -> String {
        match self.kind {
            ShellKind::Bash => self.identity.prompt(&self.cwd),
            ShellKind::Sh if self.identity.user == "root" => "# ".into(),
            ShellKind::Sh => "$ ".into(),
        }
    }

    fn enter_nested(&mut self, kind: ShellKind) {
        self.parents.push(Parent {
            kind: std::mem::replace(&mut self.kind, kind),
            cwd: self.cwd.clone(),
            prev_dir: self.prev_dir.clone(),
        });
    }

    /// Returns to the parent shell, or returns `true` if there is none.
    fn leave(&mut self, out: &mut impl Write) -> Result<bool> {
        let Some(parent) = self.parents.pop() else { return Ok(true) };
        if self.show_prompt && self.kind == ShellKind::Bash {
            writeln!(out, "exit")?;
        }
        self.kind = parent.kind;
        self.cwd = parent.cwd;
        self.prev_dir = parent.prev_dir;
        Ok(false)
    }

    /// Logs and runs one command. Returns `true` if the session should end.
    /// The command is logged with a durable `command_id` BEFORE it runs, and a
    /// matching `CommandEnd` record is emitted once execution completes.
    pub fn execute(&mut self, cmd: &str, runner: &mut impl Runner, out: &mut impl Write) -> Result<bool> {
        self.commands += 1;
        let command_id = new_command_id(&self.session, self.commands);
        let start_ts = now_rfc3339();
        let started = Instant::now();

        self.emit_with_ts(
            &start_ts,
            EventKind::Command {
                command_id: Some(command_id.clone()),
                cmd: cmd.to_owned(),
                cwd: self.cwd.display().to_string(),
            },
        )?;

        let mut should_leave = false;
        let mut exit_code = Some(0);
        let mut signal = None;
        let mut exec_error = None;
        let mut trace_status = TraceStatus::UntracedBuiltin;
        let mut trace_bytes = 0u64;
        let mut trace_truncated = false;
        let mut trace_ref = None;
        let mut trace_error = None;

        match parse_builtin(cmd) {
            Some(Builtin::Exit) => {
                should_leave = self.leave(out)?;
            }
            Some(Builtin::Nested(kind)) => self.enter_nested(kind),
            Some(Builtin::Cd(arg)) => {
                match resolve_cd(arg, &self.cwd, &self.identity.home, self.prev_dir.as_deref()) {
                    Ok(dir) => {
                        if arg == Some("-") {
                            writeln!(out, "{}", dir.display())?;
                        }
                        self.prev_dir = Some(std::mem::replace(&mut self.cwd, dir));
                    }
                    Err(msg) => {
                        exit_code = Some(1);
                        writeln!(out, "{msg}")?;
                    }
                }
            }
            None => {
                let session_view = SessionView {
                    user: &self.identity.user,
                    host: &self.identity.host,
                    src_ip: self.src_ip.as_deref(),
                    src_port: self.src_port,
                    tty: "pts/0",
                };
                if let Some(sim) = try_simulate_command(cmd, &self.persona, &session_view) {
                    write!(out, "{}", sim.stdout)?;
                    out.flush()?;
                    exit_code = Some(sim.exit_code);
                    trace_status = TraceStatus::SimulatedPersona;
                } else {
                    let outcome = runner.run(&command_id, cmd, &self.cwd);
                    exit_code = outcome.exit_code;
                    signal = outcome.signal;
                    exec_error = outcome.exec_error.clone();
                    trace_status = outcome.trace_status;
                    trace_bytes = outcome.trace_bytes;
                    trace_truncated = outcome.trace_truncated;
                    trace_error = outcome.trace_error.clone();

                    let end_ts_for_trace = now_rfc3339();
                    let envelopes = build_trace_envelopes(&self.session, &command_id, &end_ts_for_trace, &outcome);
                    if !envelopes.is_empty() {
                        let mut payload = String::new();
                        for env in &envelopes {
                            if let Ok(json) = serde_json::to_string(env) {
                                payload.push_str(&json);
                                payload.push('\n');
                            }
                        }
                        match append(&self.syscalls_log, payload.as_bytes()) {
                            Ok(()) => {
                                trace_ref = Some(format!("syscalls.jsonl#{command_id}"));
                            }
                            Err(e) => {
                                // Never silently drop trace persistence failure or emit a dangling ref,
                                // and never echo telemetry paths/internals onto the SSH session stderr.
                                let msg = format!("{e:#}");
                                trace_status = TraceStatus::Failed;
                                trace_ref = None;
                                trace_error = Some(match trace_error {
                                    Some(prev) => format!("{prev}; {msg}"),
                                    None => msg,
                                });
                            }
                        }
                    }
                }
            }
        }

        let end_ts = now_rfc3339();
        let duration_ms = started.elapsed().as_millis() as u64;
        self.emit_with_ts(
            &end_ts,
            EventKind::CommandEnd {
                command_id,
                start_ts,
                end_ts: end_ts.clone(),
                duration_ms,
                exit_code,
                signal,
                exec_error,
                trace_status,
                trace_bytes,
                trace_truncated,
                trace_ref,
                trace_error,
            },
        )?;

        Ok(should_leave)
    }

    /// Prompt → read → execute until EOF, `exit` or `logout`.
    pub fn interact(&mut self, input: &mut impl BufRead, out: &mut impl Write, runner: &mut impl Runner) -> Result<()> {
        self.start(SessionMode::Interactive)?;
        self.read_commands(input, out, runner)?;
        self.end()
    }

    fn read_commands(&mut self, input: &mut impl BufRead, out: &mut impl Write, runner: &mut impl Runner) -> Result<()> {
        let mut line = String::new();
        loop {
            if self.show_prompt {
                write!(out, "{}", self.prompt())?;
                out.flush()?;
            }
            line.clear();
            if input.read_line(&mut line)? == 0 {
                // Ctrl-D. A nested bash prints `exit` instead of a bare newline.
                if self.show_prompt && (self.parents.is_empty() || self.kind == ShellKind::Sh) {
                    writeln!(out)?;
                }
                if self.leave(out)? {
                    return Ok(());
                }
                continue;
            }
            let cmd = line.trim_end_matches(['\r', '\n']);
            if cmd.trim().is_empty() {
                continue;
            }
            match self.execute(cmd, runner, out) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                // A failed telemetry write must not end the session or expose log paths as an oracle.
                Err(_) => {}
            }
        }
    }

    /// `ssh host <cmd>`: run a single command. If that is a bare shell
    /// (`ssh host bash`), read commands until it ends.
    pub fn exec(&mut self, cmd: &str, input: &mut impl BufRead, out: &mut impl Write, runner: &mut impl Runner) -> Result<()> {
        self.start(SessionMode::Exec)?;
        let mut result = self.execute(cmd, runner, out).map(drop);
        if !self.parents.is_empty() {
            // Nothing to return to: leaving this shell ends the session.
            self.parents.clear();
            result = self.read_commands(input, out, runner);
        }
        self.end()?;
        result
    }
}

/// Fails early with a clear message if the log directory is missing.
pub fn ensure_log_dir(dir: &Path) -> Result<()> {
    let is_dir = fs::metadata(dir).map(|m| m.is_dir()).unwrap_or(false);
    ensure!(is_dir, "log directory {} is not accessible", dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeRunner {
        calls: Vec<(String, String, PathBuf)>,
        exit_code: Option<i32>,
        exec_error: Option<String>,
        trace_status: TraceStatus,
        trace_truncated: bool,
        trace_error: Option<String>,
    }

    impl FakeRunner {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                exit_code: Some(0),
                exec_error: None,
                trace_status: TraceStatus::Captured,
                trace_truncated: false,
                trace_error: None,
            }
        }
    }

    impl Runner for FakeRunner {
        fn run(&mut self, command_id: &str, cmd: &str, cwd: &Path) -> RunOutcome {
            self.calls.push((command_id.to_owned(), cmd.to_owned(), cwd.to_path_buf()));
            let trace_data = if matches!(self.trace_status, TraceStatus::Captured | TraceStatus::Truncated) {
                format!("execve(\"/bin/bash\", [\"bash\", \"-c\", \"{cmd}\"]) = 0\n").into_bytes()
            } else {
                Vec::new()
            };
            let trace_bytes = trace_data.len() as u64;
            RunOutcome {
                exit_code: self.exit_code,
                signal: None,
                exec_error: self.exec_error.clone(),
                duration_ms: 5,
                trace_status: self.trace_status,
                trace_bytes,
                trace_truncated: self.trace_truncated,
                trace_error: self.trace_error.clone(),
                trace_data,
            }
        }
    }

    fn identity(home: &Path) -> Identity {
        Identity { user: "deploy".into(), host: "web-01".into(), home: home.to_path_buf() }
    }

    fn shell(dir: &Path) -> Shell {
        let home = fs::canonicalize(dir).unwrap();
        Shell::new(
            dir.join("events.jsonl"),
            dir.join("syscalls.jsonl"),
            identity(&home),
            "10.0.0.9 5555 10.0.0.2 22",
            home,
        )
    }

    fn events(dir: &Path) -> Vec<Event> {
        fs::read_to_string(dir.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn envelopes(dir: &Path) -> Vec<TraceEnvelope> {
        fs::read_to_string(dir.join("syscalls.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn prompt_matches_bash() {
        let id = identity(Path::new("/home/deploy"));
        assert_eq!(id.prompt(Path::new("/home/deploy")), "deploy@web-01:~$ ");
        assert_eq!(id.prompt(Path::new("/home/deploy/x")), "deploy@web-01:~/x$ ");
        assert_eq!(id.prompt(Path::new("/tmp")), "deploy@web-01:/tmp$ ");
        let root = Identity { user: "root".into(), ..id };
        assert_eq!(root.prompt(Path::new("/root")), "root@web-01:/root# ");
        assert_eq!(display_dir(Path::new("/etc"), Path::new("/")), "/etc");
    }

    #[test]
    fn recognises_only_plain_builtins() {
        assert_eq!(parse_builtin("exit"), Some(Builtin::Exit));
        assert_eq!(parse_builtin("  logout "), Some(Builtin::Exit));
        assert_eq!(parse_builtin("cd"), Some(Builtin::Cd(None)));
        assert_eq!(parse_builtin("cd /tmp"), Some(Builtin::Cd(Some("/tmp"))));
        assert_eq!(parse_builtin("cd /tmp && ls"), None);
        assert_eq!(parse_builtin("cd $HOME"), None);
        assert_eq!(parse_builtin("cd a b"), None);
        assert_eq!(parse_builtin("cdrecord"), None);
        assert_eq!(parse_builtin("exitcode"), None);
    }

    #[test]
    fn resolves_cd_targets() {
        let dir = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir(home.join("sub")).unwrap();
        fs::write(home.join("file"), "x").unwrap();

        assert_eq!(resolve_cd(None, Path::new("/"), &home, None).unwrap(), home);
        assert_eq!(resolve_cd(Some("sub"), &home, &home, None).unwrap(), home.join("sub"));
        assert_eq!(resolve_cd(Some("~/sub"), Path::new("/"), &home, None).unwrap(), home.join("sub"));
        assert_eq!(resolve_cd(Some("-"), &home, &home, Some(&home.join("sub"))).unwrap(), home.join("sub"));
        assert_eq!(resolve_cd(Some("-"), &home, &home, None).unwrap_err(), "bash: cd: OLDPWD not set");
        assert_eq!(resolve_cd(Some("nope"), &home, &home, None).unwrap_err(), "bash: cd: nope: No such file or directory");
        assert_eq!(resolve_cd(Some("file"), &home, &home, None).unwrap_err(), "bash: cd: file: Not a directory");
    }

    #[test]
    fn interactive_session_logs_events_and_keeps_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir(home.join("sub")).unwrap();
        let mut sh = shell(dir.path());
        let mut runner = FakeRunner::new();
        let mut out = Vec::new();

        let input = "whoami\n\n  \ncd sub\nls -la\ncd /nonexistent\nexit\nnever-run\n";
        sh.interact(&mut io::Cursor::new(input), &mut out, &mut runner).unwrap();

        // Only non-builtins reach bash, and they run in the current directory.
        let ran: Vec<_> = runner.calls.iter().map(|(_, c, d)| (c.clone(), d.clone())).collect();
        assert_eq!(ran, [("whoami".into(), home.clone()), ("ls -la".into(), home.join("sub"))]);

        let ev = events(dir.path());
        assert!(matches!(ev[0].kind, EventKind::SessionStart { mode: SessionMode::Interactive, .. }));
        let cmds: Vec<_> = ev
            .iter()
            .filter_map(|e| match &e.kind {
                EventKind::Command { cmd, .. } => Some(cmd.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(cmds, ["whoami", "cd sub", "ls -la", "cd /nonexistent", "exit"]);
        assert_eq!(ev.last().unwrap().kind, EventKind::SessionEnd { commands: 5 });
        assert!(ev.iter().all(|e| e.session == sh.session_id() && e.src_ip.as_deref() == Some("10.0.0.9")));

        let shown = String::from_utf8(out).unwrap();
        assert!(shown.contains("deploy@web-01:~/sub$ "), "{shown}");
        assert!(shown.contains("bash: cd: /nonexistent: No such file or directory"));
        let traces = envelopes(dir.path());
        assert_eq!(traces.len(), 2);
        assert_eq!(traces[0].command_id, runner.calls[0].0);
        assert_eq!(traces[1].command_id, runner.calls[1].0);
        assert!(traces.iter().all(|t| t.session_id == sh.session_id()));
    }

    fn commands(dir: &Path) -> Vec<String> {
        events(dir)
            .into_iter()
            .filter_map(|e| match e.kind {
                EventKind::Command { cmd, .. } => Some(cmd),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn nested_shell_commands_are_logged_one_by_one() {
        for nested in ["bash", "sh", "/bin/bash", "/bin/sh", "bash -i", "bash --login"] {
            let dir = tempfile::tempdir().unwrap();
            let home = fs::canonicalize(dir.path()).unwrap();
            let mut runner = FakeRunner::new();

            let input = format!("{nested}\nwhoami\nexit\nid\nexit\nnever-run\n");
            shell(dir.path()).interact(&mut io::Cursor::new(input), &mut Vec::new(), &mut runner).unwrap();

            // The nested shell itself never reaches the runner, which would
            // hide everything typed in it until it ends.
            let ran: Vec<_> = runner.calls.iter().map(|(_, c, d)| (c.clone(), d.clone())).collect();
            assert_eq!(ran, [("whoami".into(), home.clone()), ("id".into(), home)], "{nested}");
            assert_eq!(commands(dir.path()), [nested, "whoami", "exit", "id", "exit"]);
        }
    }

    #[test]
    fn leaving_a_nested_shell_restores_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir(home.join("sub")).unwrap();
        let mut runner = FakeRunner::new();

        let input = "bash\ncd sub\nls\nexit\nls\n";
        shell(dir.path()).interact(&mut io::Cursor::new(input), &mut Vec::new(), &mut runner).unwrap();

        let ran: Vec<_> = runner.calls.iter().map(|(_, c, d)| (c.clone(), d.clone())).collect();
        assert_eq!(ran, [("ls".into(), home.join("sub")), ("ls".into(), home)]);
    }

    #[test]
    fn shells_with_a_script_or_command_still_run_for_real() {
        for cmd in ["bash x.sh", "bash -c id", "sh -c 'id'", "bash && id", "cat x | sh", "bashful"] {
            assert_eq!(parse_builtin(cmd), None, "{cmd}");
        }
    }

    #[test]
    fn eof_ends_the_session_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let mut sh = shell(dir.path());
        sh.interact(&mut io::Cursor::new("ls"), &mut Vec::new(), &mut FakeRunner::new()).unwrap();
        assert_eq!(events(dir.path()).last().unwrap().kind, EventKind::SessionEnd { commands: 1 });
    }

    #[test]
    fn exec_mode_runs_one_command() {
        let dir = tempfile::tempdir().unwrap();
        let mut sh = shell(dir.path());
        let mut runner = FakeRunner::new();
        sh.exec("uname -a", &mut io::empty(), &mut Vec::new(), &mut runner).unwrap();
        assert_eq!(runner.calls.len(), 1);
        let ev = events(dir.path());
        assert!(matches!(ev[0].kind, EventKind::SessionStart { mode: SessionMode::Exec, .. }));
        assert_eq!(ev.len(), 4);
    }

    #[test]
    fn exec_of_a_bare_shell_logs_what_is_typed_in_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut runner = FakeRunner::new();
        let mut input = io::Cursor::new("whoami
exit
never-run
");
        shell(dir.path()).exec("bash", &mut input, &mut Vec::new(), &mut runner).unwrap();
        assert_eq!(commands(dir.path()), ["bash", "whoami", "exit"]);
        assert_eq!(runner.calls.len(), 1);
        assert_eq!(events(dir.path()).last().unwrap().kind, EventKind::SessionEnd { commands: 3 });
    }

    #[test]
    fn nested_shells_show_their_own_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        let input = "bash
exit
sh
exit
exit
";
        shell(dir.path()).interact(&mut io::Cursor::new(input), &mut out, &mut FakeRunner::new()).unwrap();
        let bash = "deploy@web-01:~$ ";
        // Typed text is echoed by the terminal, so it is not in `out`.
        assert_eq!(String::from_utf8(out).unwrap(), format!("{bash}{bash}exit
{bash}$ {bash}"));
    }

    #[test]
    fn no_prompts_without_a_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let mut sh = shell(dir.path());
        sh.show_prompt = false;
        let mut out = Vec::new();
        sh.interact(&mut io::Cursor::new("bash
id
exit
ls
"), &mut out, &mut FakeRunner::new()).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "");
    }

    #[test]
    fn launches_like_bash() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // What sshd runs.
        assert_eq!(launch_mode(&args(&[]), false), Launch::Interactive);
        assert_eq!(launch_mode(&args(&["-c", "id"]), false), Launch::Exec("id"));
        assert_eq!(launch_mode(&args(&["-l"]), false), Launch::Interactive);
        // `bash x.sh` finds us first in PATH.
        assert_eq!(launch_mode(&args(&["x.sh"]), false), Launch::RealBash);
        // Started by a command we already trace: strace cannot be nested.
        for a in [args(&[]), args(&["-c", "id"]), args(&["x.sh"])] {
            assert_eq!(launch_mode(&a, true), Launch::RealBash);
        }
    }

    #[test]
    fn detects_a_tracer() {
        assert!(is_traced("Name:	bash
TracerPid:	42
Uid:	1000
"));
        assert!(!is_traced("Name:	bash
TracerPid:	0
Uid:	1000
"));
        assert!(!is_traced(""));
    }

    /// `bash` in PATH is this program, so a relative name would recurse forever.
    #[test]
    fn commands_run_in_the_real_bash() {
        let cmd = traced_command(Path::new("/tmp/t"), "id", Path::new("/"));
        let args: Vec<_> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(
            args,
            ["-f", "-ttt", "-s", "256", "-o", "/tmp/t", "/bin/bash", "-c", "id", "bash"]
        );
        assert_eq!(real_bash_command("id", Path::new("/")).get_program(), "/bin/bash");
    }

    #[test]
    fn caps_large_traces() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.log");
        fs::write(&path, "a".repeat(100)).unwrap();
        let capped = String::from_utf8(read_capped(&path, 10).unwrap()).unwrap();
        assert_eq!(capped, "aaaaaaaaaa\n+++ blackspider: trace truncated, 100 bytes total +++\n");
        assert_eq!(read_capped(&path, 1000).unwrap().len(), 100);
    }

    #[test]
    fn trace_files_are_unique() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = StraceRunner::new(dir.path());
        let ((a, _fa), (b, _fb)) = (r.new_trace_file("s-c1").unwrap(), r.new_trace_file("s-c2").unwrap());
        assert_ne!(a, b);
        assert!(a.exists() && b.exists());
        assert_eq!(a.parent(), b.parent());
    }

    #[test]
    fn log_dir_check() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ensure_log_dir(dir.path()).is_ok());
        assert!(ensure_log_dir(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn pre_execution_logging_fails_closed_before_running_command() {
        let dir = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        // Plant a directory at events.jsonl so append fails before command execution.
        let events_dir = dir.path().join("events.jsonl");
        fs::create_dir(&events_dir).unwrap();
        let mut sh = Shell::new(events_dir, dir.path().join("syscalls.jsonl"), identity(&home), "", home);
        let mut runner = FakeRunner::new();

        let err = sh.execute("id", &mut runner, &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("appending to"));
        assert!(runner.calls.is_empty(), "command must not execute if pre-exec log fails");
    }

    #[test]
    fn trace_persistence_failure_marks_command_end_failed_visibly() {
        let dir = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        // Plant a directory at syscalls.jsonl so trace persistence fails.
        let syscalls_dir = dir.path().join("syscalls.jsonl");
        fs::create_dir(&syscalls_dir).unwrap();
        let mut sh = Shell::new(dir.path().join("events.jsonl"), syscalls_dir, identity(&home), "", home);
        let mut runner = FakeRunner::new();

        sh.execute("id", &mut runner, &mut Vec::new()).unwrap();
        let ev = events(dir.path());
        assert_eq!(ev.len(), 2);
        match &ev[1].kind {
            EventKind::CommandEnd { trace_status, trace_ref, trace_error, .. } => {
                assert_eq!(*trace_status, TraceStatus::Failed);
                assert_eq!(*trace_ref, None);
                assert!(trace_error.as_deref().is_some_and(|e| e.contains("refusing to write")));
            }
            other => panic!("expected CommandEnd, got {other:?}"),
        }
    }

    #[test]
    fn runner_failure_and_strace_unavailable_preserve_command_end_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let mut sh = shell(dir.path());
        let mut runner = FakeRunner::new();
        runner.exit_code = None;
        runner.exec_error = Some("No such file or directory".into());
        runner.trace_status = TraceStatus::StraceUnavailable;
        runner.trace_error = Some("strace binary not found".into());

        sh.execute("missing_cmd", &mut runner, &mut Vec::new()).unwrap();
        let ev = events(dir.path());
        assert!(matches!(ev[0].kind, EventKind::Command { command_id: Some(_), .. }));
        match (&ev[0].kind, &ev[1].kind) {
            (
                EventKind::Command { command_id: Some(start_id), .. },
                EventKind::CommandEnd {
                    command_id: end_id,
                    exit_code,
                    exec_error,
                    trace_status,
                    trace_ref,
                    trace_error,
                    ..
                },
            ) => {
                assert_eq!(start_id, end_id);
                assert_eq!(*exit_code, None);
                assert_eq!(exec_error.as_deref(), Some("No such file or directory"));
                assert_eq!(*trace_status, TraceStatus::StraceUnavailable);
                assert_eq!(*trace_ref, None);
                assert_eq!(trace_error.as_deref(), Some("strace binary not found"));
            }
            other => panic!("unexpected lifecycle pair: {other:?}"),
        }
    }

    #[test]
    fn concurrent_sessions_keep_distinct_ids_and_non_mixed_traces() {
        let dir = tempfile::tempdir().unwrap();
        let mut sh1 = shell(dir.path());
        let mut sh2 = shell(dir.path());
        let mut runner = FakeRunner::new();

        sh1.execute("whoami", &mut runner, &mut Vec::new()).unwrap();
        sh2.execute("uname -a", &mut runner, &mut Vec::new()).unwrap();

        let traces = envelopes(dir.path());
        assert_eq!(traces.len(), 2);
        assert_ne!(traces[0].command_id, traces[1].command_id);
        assert_eq!(traces[0].session_id, sh1.session_id());
        assert_eq!(traces[1].session_id, sh2.session_id());
        assert!(traces[0].lines[0].contains("whoami"));
        assert!(traces[1].lines[0].contains("uname -a"));
    }

    #[test]
    fn build_trace_envelopes_chunks_large_traces_deterministically() {
        let line = "execve(\"/bin/true\", [\"true\"], 0x7fff) = 0\n";
        let repeat = (MAX_TRACE_CHUNK_BYTES / line.len()) + 50;
        let data = line.repeat(repeat).into_bytes();
        let outcome = RunOutcome {
            exit_code: Some(0),
            signal: None,
            exec_error: None,
            duration_ms: 12,
            trace_status: TraceStatus::Truncated,
            trace_bytes: (data.len() + 1024) as u64,
            trace_truncated: true,
            trace_error: None,
            trace_data: data,
        };
        let envs = build_trace_envelopes("s1", "s1-c0001", "2026-12-04T00:00:00Z", &outcome);
        assert!(envs.len() >= 2);
        for (i, env) in envs.iter().enumerate() {
            assert_eq!(env.chunk_index, i);
            assert_eq!(env.is_final, i + 1 == envs.len());
            assert_eq!(env.session_id, "s1");
            assert_eq!(env.command_id, "s1-c0001");
            assert_eq!(env.trace_status, TraceStatus::Truncated);
            assert!(env.trace_truncated);
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks_when_appending_or_reading_traces() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("victim");
        fs::write(&target, "untouched").unwrap();
        let link = dir.path().join("events.jsonl");
        symlink(&target, &link).unwrap();

        let err = open_append_no_symlink(&link).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let err2 = read_capped(&link, 100).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
    }

    #[test]
    fn simulated_persona_commands_do_not_invoke_runner_and_emit_distinct_telemetry() {
        let dir = tempfile::tempdir().unwrap();
        let events_log = dir.path().join("events.jsonl");
        let syscalls_log = dir.path().join("syscalls.jsonl");
        let id = Identity { user: "deploy".into(), host: "web-prod-01".into(), home: dir.path().into() };
        let mut shell = Shell::new(
            events_log.clone(),
            syscalls_log.clone(),
            id,
            "198.51.100.77 45123 172.30.99.2 22",
            dir.path().to_path_buf(),
        );
        let mut runner = FakeRunner::new();
        let mut out = Vec::new();

        // 1. Simulated command: must NOT call FakeRunner and MUST record TraceStatus::SimulatedPersona.
        assert!(!shell.execute("ps aux", &mut runner, &mut out).unwrap());
        let ps_out = String::from_utf8_lossy(&out).into_owned();
        assert!(ps_out.contains("nginx: worker process"));
        assert!(ps_out.contains("gunicorn"));
        assert!(runner.calls.is_empty(), "simulated commands must never invoke bash/strace runner");
        assert!(!syscalls_log.exists(), "simulated commands must not emit fake syscall files");

        // 2. Real command: must call FakeRunner and record TraceStatus::Captured.
        out.clear();
        assert!(!shell.execute("echo real_exec", &mut runner, &mut out).unwrap());
        assert_eq!(runner.calls.len(), 1);
        assert_eq!(runner.calls[0].1, "echo real_exec");

        let logged: Vec<Event> = fs::read_to_string(&events_log)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(logged.len(), 4);
        assert!(matches!(&logged[0].kind, EventKind::Command { cmd, .. } if cmd == "ps aux"));
        assert!(matches!(
            &logged[1].kind,
            EventKind::CommandEnd { trace_status: TraceStatus::SimulatedPersona, trace_bytes: 0, exit_code: Some(0), .. }
        ));
        assert!(matches!(&logged[2].kind, EventKind::Command { cmd, .. } if cmd == "echo real_exec"));
        assert!(matches!(
            &logged[3].kind,
            EventKind::CommandEnd { trace_status: TraceStatus::Captured, .. }
        ));
    }

    #[test]
    fn telemetry_failures_do_not_leak_internals_via_shell_output_oracle() {
        let dir = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(dir.path()).unwrap();
        let events_log = dir.path().join("events.jsonl");
        let syscalls_dir = dir.path().join("syscalls.jsonl");
        fs::create_dir(&syscalls_dir).unwrap();

        let mut sh = Shell::new(events_log.clone(), syscalls_dir, identity(&home), "", home);
        let mut runner = FakeRunner::new();
        let mut out = Vec::new();

        // Even when trace persistence fails, command stdout remains free of telemetry paths/oracle messages.
        sh.execute("id", &mut runner, &mut out).unwrap();
        let rendered = String::from_utf8_lossy(&out);
        assert!(!rendered.contains("blackspider"));
        assert!(!rendered.contains("syscalls.jsonl"));
        assert!(!rendered.contains("sysstat"));

        // Interactive read_commands on failed events log must not terminate or emit oracle paths to output.
        let mut sh2 = Shell::new(dir.path().to_path_buf(), dir.path().join("s.jsonl"), identity(dir.path()), "", dir.path().to_path_buf());
        sh2.show_prompt = false;
        let mut input = std::io::Cursor::new(b"echo hello\nexit\n");
        let mut out2 = Vec::new();
        sh2.read_commands(&mut input, &mut out2, &mut runner).unwrap();
        let rendered2 = String::from_utf8_lossy(&out2);
        assert!(!rendered2.contains("events.jsonl"));
        assert!(!rendered2.contains("blackspider"));
    }
}
