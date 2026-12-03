//! Runtime paths. Defaults match the layout inside the image
//! (WORKDIR /agent); each can be overridden with an environment variable.

use std::path::PathBuf;

fn path_from_env(var: &str, default: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

/// Where the honeypot writes its raw logs. Looks like an ordinary system folder,
/// because an intruder can see it. The honeypot relies on this default: setting
/// `BLACKSPIDER_LOG_DIR` in its container would show up in `env`.
/// Keep in sync with `honeypot/Dockerfile` and `docker-compose.yml`.
pub const DEFAULT_LOG_DIR: &str = "/var/log/sysstat";

pub struct Paths {
    pub honeypot_events: PathBuf,
    pub honeypot_syscalls: PathBuf,
    pub output_dir: PathBuf,
    pub embedding_model_dir: PathBuf,
    pub classifier: PathBuf,
    pub transition_matrix: PathBuf,
    pub mitre_bundle: PathBuf,
}

impl Paths {
    pub fn from_env() -> Self {
        let log_dir = path_from_env("BLACKSPIDER_LOG_DIR", DEFAULT_LOG_DIR);
        Self {
            honeypot_events: log_dir.join("events.jsonl"),
            honeypot_syscalls: log_dir.join("syscalls.log"),
            output_dir: path_from_env("BLACKSPIDER_OUTPUT_DIR", "/agent/output"),
            embedding_model_dir: path_from_env("BLACKSPIDER_EMBEDDING_MODEL", "models/minilm"),
            classifier: path_from_env("BLACKSPIDER_CLASSIFIER", "trained_models/classifier.json"),
            transition_matrix: path_from_env(
                "BLACKSPIDER_TRANSITION_MATRIX",
                "data/transition_matrix.json",
            ),
            mitre_bundle: path_from_env("BLACKSPIDER_MITRE_BUNDLE", "data/enterprise-attack.json"),
        }
    }

    pub fn clean_commands(&self) -> PathBuf {
        self.output_dir.join("clean_commands.log")
    }

    pub fn clean_events(&self) -> PathBuf {
        self.output_dir.join("clean_events.jsonl")
    }

    /// Saved read positions, so restarts don't reprocess old log lines.
    pub fn state_dir(&self) -> PathBuf {
        self.output_dir.join(".state")
    }

    pub fn clean_syscalls(&self) -> PathBuf {
        self.output_dir.join("clean_syscalls.log")
    }

    pub fn intent_summary(&self) -> PathBuf {
        self.output_dir.join("intent_output_log.jsonl")
    }

    pub fn intent_full(&self) -> PathBuf {
        self.output_dir.join("intent_full_output.jsonl")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_log_dir_does_not_reveal_the_honeypot() {
        let log_dir = Paths::from_env().honeypot_events.display().to_string();
        for tell in ["honeypot", "spider", "decoy", "trap"] {
            assert!(!log_dir.contains(tell), "{log_dir} contains {tell:?}");
        }
    }

    /// A mismatch loses all telemetry without an error.
    #[test]
    fn containers_use_the_default_log_dir() {
        let dockerfile = include_str!("../honeypot/Dockerfile");
        let compose = include_str!("../docker-compose.yml");
        assert!(dockerfile.contains(&format!("mkdir -p {DEFAULT_LOG_DIR} ")));
        assert_eq!(compose.matches(&format!("honeypot_logs:{DEFAULT_LOG_DIR}")).count(), 2);
    }
}
