//! Login shell for the honeypot's `attacker` account.
//!
//! Interactive logins get a prompt loop. `ssh host <cmd>` (sshd runs
//! `shell -c <cmd>`) logs and runs that one command.

use std::{fs, io};

use anyhow::Result;
use blackspider::config::Paths;
use blackspider::shell::{Identity, Shell, StraceRunner, ensure_log_dir};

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

fn main() -> Result<()> {
    let paths = Paths::from_env();
    if let Some(dir) = paths.honeypot_events.parent() {
        ensure_log_dir(dir)?;
    }

    let identity = Identity::from_env();
    let cwd = std::env::current_dir()
        .and_then(fs::canonicalize)
        .unwrap_or_else(|_| identity.home.clone());
    let connection = std::env::var("SSH_CONNECTION").unwrap_or_default();
    let mut shell = Shell::new(paths.honeypot_events, paths.honeypot_syscalls, identity, &connection, cwd);
    let mut runner = StraceRunner::new(std::env::temp_dir());

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [flag, cmd, ..] if flag == "-c" => shell.exec(cmd, &mut runner, &mut io::stdout()),
        _ => {
            survive_interrupts()?;
            shell.interact(&mut io::stdin().lock(), &mut io::stdout(), &mut runner)
        }
    }
}
