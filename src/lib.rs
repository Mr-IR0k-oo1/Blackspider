//! BlackSpider: SSH honeypot telemetry in Rust.
//!
//! - `fake-shell` is the attacker's login shell inside the honeypot. It logs
//!   commands and records their syscalls with `strace`.
//! - `blackspider` is the agent. It cleans those logs and runs the intent
//!   pipeline (embedding → tactic classifier → transition model → MITRE ATT&CK).
//!
//! Modules that need the ML stack are behind the `agent` feature.

#[cfg(feature = "agent")]
pub mod analyst;
pub mod auth;
pub mod classifier;
pub mod cleaner;
pub mod config;
pub mod detect;
#[cfg(feature = "agent")]
pub mod embedding;
pub mod events;
#[cfg(feature = "agent")]
pub mod intent;
pub mod integrity;
pub mod mitre;
pub mod network;
pub mod persona;
pub mod session;
pub mod shell;
pub mod storage;
pub mod tail;
#[cfg(feature = "agent")]
pub mod train;
pub mod transition;
