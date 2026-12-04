//! Login shell for the honeypot's `deploy` account, installed there as
//! `/usr/local/bin/bash`.
//!
//! Interactive logins get a prompt loop. `ssh host <cmd>` (sshd runs
//! `shell -c <cmd>`) logs and runs that one command. Any other use of `bash`
//! becomes the real one; see [`launch_mode`].

use std::io::{self, IsTerminal};
use std::{env, fs};

use anyhow::Result;
use blackspider::config::Paths;
use blackspider::shell::{Identity, Launch, Shell, StraceRunner, ensure_log_dir, is_traced, launch_mode};

/// Ctrl-C / Ctrl-\ should stop the running command, not the attacker's session.
/// Installing a handler (rather than ignoring the signal) keeps the shell alive
/// while child processes, which reset handlers on exec, still get the default
/// behaviour and terminate.
#[cfg(unix)]
fn survive_interrupts() -> Result<()> {
    use signal_hook::consts::signal::{SIGINT, SIGQUIT};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let flag = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGINT, Arc::clone(&flag))?;
    signal_hook::flag::register(SIGQUIT, flag)?;
    Ok(())
}

#[cfg(not(unix))]
fn survive_interrupts() -> Result<()> {
    Ok(())
}

/// Replaces this process with the real bash. Returns only on failure.
#[cfg(unix)]
fn become_real_bash() -> Result<()> {
    use std::os::unix::process::CommandExt;

    let mut args = env::args_os();
    let name = args.next().unwrap_or_else(|| "bash".into());
    Err(std::process::Command::new(blackspider::shell::REAL_BASH).arg0(name).args(args).exec().into())
}

#[cfg(not(unix))]
fn become_real_bash() -> Result<()> {
    anyhow::bail!("only supported on Unix")
}

fn run_session(launch: Launch<'_>) -> Result<()> {
    let paths = Paths::from_env();
    if let Some(dir) = paths.honeypot_events.parent() {
        ensure_log_dir(dir)?;
    }

    let identity = Identity::from_env();
    let cwd = env::current_dir()
        .and_then(fs::canonicalize)
        .unwrap_or_else(|_| identity.home.clone());
    let connection = env::var("SSH_CONNECTION").unwrap_or_default();
    let mut shell = Shell::new(paths.honeypot_events, paths.honeypot_syscalls, identity, &connection, cwd);
    let mut runner = StraceRunner::new(env::temp_dir());

    shell.show_prompt = io::stdin().is_terminal();
    let (mut input, mut out) = (io::stdin().lock(), io::stdout());

    survive_interrupts()?;
    match launch {
        Launch::Exec(cmd) => shell.exec(cmd, &mut input, &mut out, &mut runner),
        _ => shell.interact(&mut input, &mut out, &mut runner),
    }
}

fn main() -> std::process::ExitCode {
    // Lossy, because the arguments may not be UTF-8 (`bash caf\xe9.sh`).
    let args: Vec<String> = env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let traced = is_traced(&fs::read_to_string("/proc/self/status").unwrap_or_default());
    let launch = launch_mode(&args, traced);
    if launch == Launch::RealBash {
        if let Err(e) = become_real_bash() {
            eprintln!("bash: {e}");
            return std::process::ExitCode::from(126);
        }
        return std::process::ExitCode::SUCCESS;
    }

    // Never print internal telemetry paths or error details back to the SSH session.
    match run_session(launch) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::from(1),
    }
}
