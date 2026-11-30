//! The honeypot's login shell.
//!
//! Every command is logged as an [`Event`] to `events.jsonl`, then run with
//! `bash -c` under `strace -f`; the trace is appended to `syscalls.log`.
//! `cd` and `exit` are handled here so the working directory persists across
//! commands, as it would in a real shell.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, ensure};

use crate::events::{Event, EventKind, SessionMode, new_session_id, now_rfc3339, parse_ssh_connection};

/// Per-command cap on stored trace data; `strace -f` of a busy command can
/// produce hundreds of MB.
pub const MAX_TRACE_BYTES: u64 = 4 * 1024 * 1024;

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
            .unwrap_or_else(|_| "attacker".into());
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

#[derive(Debug, PartialEq, Eq)]
pub enum Builtin<'a> {
    Cd(Option<&'a str>),
    Exit,
}

/// Recognises a plain `cd [dir]`, `exit` or `logout`. Anything with shell
/// syntax (`cd /tmp && ls`) goes to bash unchanged.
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

/// Runs one command in `cwd` and returns its syscall trace.
pub trait Runner {
    fn run(&mut self, cmd: &str, cwd: &Path) -> io::Result<Vec<u8>>;
}

/// Runs `bash -c <cmd>` under `strace -f`, inheriting the terminal.
pub struct StraceRunner {
    trace_dir: PathBuf,
}

impl StraceRunner {
    pub fn new(trace_dir: impl Into<PathBuf>) -> Self {
        Self { trace_dir: trace_dir.into() }
    }

    /// A fresh trace file per command, so concurrent sessions never share one.
    /// `create_new` refuses to follow a pre-planted file or symlink.
    fn new_trace_file(&self) -> io::Result<PathBuf> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        loop {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = self.trace_dir.join(format!("bs-trace-{}-{n}.log", std::process::id()));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl Runner for StraceRunner {
    fn run(&mut self, cmd: &str, cwd: &Path) -> io::Result<Vec<u8>> {
        let trace = self.new_trace_file()?;
        let status = Command::new("strace")
            .arg("-f")
            .arg("-o")
            .arg(&trace)
            .args(["bash", "-c", cmd])
            .current_dir(cwd)
            .status();
        let result = match status {
            Ok(_) => read_capped(&trace, MAX_TRACE_BYTES),
            // No strace available: still run the command, just untraced.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Command::new("bash").args(["-c", cmd]).current_dir(cwd).status()?;
                Ok(Vec::new())
            }
            Err(e) => Err(e),
        };
        let _ = fs::remove_file(&trace);
        result
    }
}

/// Reads at most `cap` bytes; if the file was longer, ends with a marker line.
pub fn read_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut buf = Vec::with_capacity(len.min(cap) as usize);
    file.take(cap).read_to_end(&mut buf)?;
    if len > cap {
        if buf.last() != Some(&b'\n') {
            buf.push(b'\n');
        }
        buf.extend_from_slice(format!("+++ blackspider: trace truncated, {len} bytes total +++\n").as_bytes());
    }
    Ok(buf)
}

// ---------------------------------------------------------------- session

fn append(path: &Path, data: &[u8]) -> Result<()> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(data))
        .with_context(|| format!("appending to {}", path.display()))
}

pub struct Shell {
    events_log: PathBuf,
    syscalls_log: PathBuf,
    identity: Identity,
    session: String,
    src_ip: Option<String>,
    src_port: Option<u16>,
    cwd: PathBuf,
    prev_dir: Option<PathBuf>,
    commands: usize,
}

impl Shell {
    pub fn new(events_log: PathBuf, syscalls_log: PathBuf, identity: Identity, ssh_connection: &str, cwd: PathBuf) -> Self {
        let (src_ip, src_port) = parse_ssh_connection(ssh_connection);
        Self {
            events_log,
            syscalls_log,
            identity,
            session: new_session_id(),
            src_ip,
            src_port,
            cwd,
            prev_dir: None,
            commands: 0,
        }
    }

    pub fn session_id(&self) -> &str {
        &self.session
    }

    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    fn emit(&self, kind: EventKind) -> Result<()> {
        let event = Event {
            ts: now_rfc3339(),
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

    /// Logs and runs one command. Returns `true` if the shell should exit.
    /// The command is logged before it runs, so it is captured even if it
    /// never returns.
    pub fn execute(&mut self, cmd: &str, runner: &mut impl Runner, out: &mut impl Write) -> Result<bool> {
        self.commands += 1;
        self.emit(EventKind::Command { cmd: cmd.to_owned(), cwd: self.cwd.display().to_string() })?;

        match parse_builtin(cmd) {
            Some(Builtin::Exit) => return Ok(true),
            Some(Builtin::Cd(arg)) => {
                match resolve_cd(arg, &self.cwd, &self.identity.home, self.prev_dir.as_deref()) {
                    Ok(dir) => {
                        if arg == Some("-") {
                            writeln!(out, "{}", dir.display())?;
                        }
                        self.prev_dir = Some(std::mem::replace(&mut self.cwd, dir));
                    }
                    Err(msg) => writeln!(out, "{msg}")?,
                }
            }
            None => {
                let trace = runner.run(cmd, &self.cwd).context("running command")?;
                if !trace.is_empty() {
                    append(&self.syscalls_log, &trace)?;
                }
            }
        }
        Ok(false)
    }

    /// Prompt → read → execute until EOF, `exit` or `logout`.
    pub fn interact(&mut self, input: &mut impl BufRead, out: &mut impl Write, runner: &mut impl Runner) -> Result<()> {
        self.start(SessionMode::Interactive)?;
        let mut line = String::new();
        loop {
            write!(out, "{}", self.identity.prompt(&self.cwd))?;
            out.flush()?;
            line.clear();
            if input.read_line(&mut line)? == 0 {
                writeln!(out)?;
                break;
            }
            let cmd = line.trim_end_matches(['\r', '\n']);
            if cmd.trim().is_empty() {
                continue;
            }
            match self.execute(cmd, runner, out) {
                Ok(true) => break,
                Ok(false) => {}
                // A failed run must not end the session; the attacker keeps their shell.
                Err(e) => eprintln!("{e:#}"),
            }
        }
        self.end()
    }

    /// `ssh host <cmd>`: run a single command.
    pub fn exec(&mut self, cmd: &str, runner: &mut impl Runner, out: &mut impl Write) -> Result<()> {
        self.start(SessionMode::Exec)?;
        let result = self.execute(cmd, runner, out).map(drop);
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

    struct FakeRunner(Vec<(String, PathBuf)>);
    impl Runner for FakeRunner {
        fn run(&mut self, cmd: &str, cwd: &Path) -> io::Result<Vec<u8>> {
            self.0.push((cmd.to_owned(), cwd.to_path_buf()));
            Ok(format!("execve(\"/bin/bash\", [\"bash\", \"-c\", \"{cmd}\"]) = 0\n").into_bytes())
        }
    }

    fn identity(home: &Path) -> Identity {
        Identity { user: "attacker".into(), host: "web-01".into(), home: home.to_path_buf() }
    }

    fn shell(dir: &Path) -> Shell {
        let home = fs::canonicalize(dir).unwrap();
        Shell::new(
            dir.join("events.jsonl"),
            dir.join("syscalls.log"),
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

    #[test]
    fn prompt_matches_bash() {
        let id = identity(Path::new("/home/attacker"));
        assert_eq!(id.prompt(Path::new("/home/attacker")), "attacker@web-01:~$ ");
        assert_eq!(id.prompt(Path::new("/home/attacker/x")), "attacker@web-01:~/x$ ");
        assert_eq!(id.prompt(Path::new("/tmp")), "attacker@web-01:/tmp$ ");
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
        let mut runner = FakeRunner(Vec::new());
        let mut out = Vec::new();

        let input = "whoami\n\n  \ncd sub\nls -la\ncd /nonexistent\nexit\nnever-run\n";
        sh.interact(&mut io::Cursor::new(input), &mut out, &mut runner).unwrap();

        // Only non-builtins reach bash, and they run in the current directory.
        assert_eq!(runner.0, [("whoami".into(), home.clone()), ("ls -la".into(), home.join("sub"))]);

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
        assert!(shown.contains("attacker@web-01:~/sub$ "), "{shown}");
        assert!(shown.contains("bash: cd: /nonexistent: No such file or directory"));
        assert_eq!(fs::read_to_string(dir.path().join("syscalls.log")).unwrap().lines().count(), 2);
    }

    #[test]
    fn eof_ends_the_session_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let mut sh = shell(dir.path());
        sh.interact(&mut io::Cursor::new("ls"), &mut Vec::new(), &mut FakeRunner(Vec::new())).unwrap();
        assert_eq!(events(dir.path()).last().unwrap().kind, EventKind::SessionEnd { commands: 1 });
    }

    #[test]
    fn exec_mode_runs_one_command() {
        let dir = tempfile::tempdir().unwrap();
        let mut sh = shell(dir.path());
        let mut runner = FakeRunner(Vec::new());
        sh.exec("uname -a", &mut runner, &mut Vec::new()).unwrap();
        assert_eq!(runner.0.len(), 1);
        let ev = events(dir.path());
        assert!(matches!(ev[0].kind, EventKind::SessionStart { mode: SessionMode::Exec, .. }));
        assert_eq!(ev.len(), 3);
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
        let r = StraceRunner::new(dir.path());
        let (a, b) = (r.new_trace_file().unwrap(), r.new_trace_file().unwrap());
        assert_ne!(a, b);
        assert!(a.exists() && b.exists());
    }

    #[test]
    fn log_dir_check() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ensure_log_dir(dir.path()).is_ok());
        assert!(ensure_log_dir(&dir.path().join("missing")).is_err());
    }
}
