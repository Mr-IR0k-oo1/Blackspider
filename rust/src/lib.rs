//! Rust port of the BlackSpider comm-agent.
//!
//! Two binaries share this library:
//! - `cleaner` tails the honeypot logs and writes clean command/syscall datasets.
//! - `intent-listener` tails the clean commands and runs the intent pipeline
//!   (embedding → tactic classifier → transition model → MITRE ATT&CK mapping).

pub mod classifier;
pub mod cleaner;
pub mod config;
pub mod embedding;
pub mod intent;
pub mod mitre;
pub mod session;
pub mod tail;
pub mod transition;
