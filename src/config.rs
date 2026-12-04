//! Runtime paths. Defaults match the layout inside the image
//! (WORKDIR /agent); each can be overridden with an environment variable.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

fn path_from_env(var: &str, default: &str) -> PathBuf {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn asset_path_from_env(var: &str, docker_default: &str, local_asset_default: &str) -> PathBuf {
    if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
        return PathBuf::from(val);
    }
    let docker_path = PathBuf::from(docker_default);
    if docker_path.exists() {
        return docker_path;
    }
    let local_path = PathBuf::from(local_asset_default);
    if local_path.exists() {
        return local_path;
    }
    docker_path
}

fn u64_from_lookup<F: Fn(&str) -> Option<String>>(get: &F, var: &str, default: u64) -> u64 {
    match get(var) {
        Some(v) if !v.trim().is_empty() => match v.trim().parse::<u64>() {
            Ok(parsed) => parsed,
            Err(e) => {
                eprintln!("[config] invalid {var}={v:?} ({e}); using default {default}");
                default
            }
        },
        _ => default,
    }
}

fn usize_from_lookup<F: Fn(&str) -> Option<String>>(get: &F, var: &str, default: usize) -> usize {
    match get(var) {
        Some(v) if !v.trim().is_empty() => match v.trim().parse::<usize>() {
            Ok(parsed) => parsed,
            Err(e) => {
                eprintln!("[config] invalid {var}={v:?} ({e}); using default {default}");
                default
            }
        },
        _ => default,
    }
}

pub const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_ROTATED_FILES: usize = 5;
pub const DEFAULT_MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;
pub const DEFAULT_RAW_MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_OUTPUT_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitPolicy {
    /// Rotate oversized active files and prune oldest rotated archives to stay within budget.
    RotateAndPrune,
    /// Stop appending new records once total storage budget is full after pruning archives.
    HaltWrites,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionConfig {
    pub max_file_bytes: u64,
    pub max_rotated_files: usize,
    pub max_age_secs: u64,
    pub raw_max_total_bytes: u64,
    pub output_max_total_bytes: u64,
    pub limit_policy: LimitPolicy,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_rotated_files: DEFAULT_MAX_ROTATED_FILES,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            raw_max_total_bytes: DEFAULT_RAW_MAX_TOTAL_BYTES,
            output_max_total_bytes: DEFAULT_OUTPUT_MAX_TOTAL_BYTES,
            limit_policy: LimitPolicy::RotateAndPrune,
        }
    }
}

impl RetentionConfig {
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F: Fn(&str) -> Option<String>>(get: F) -> Self {
        let limit_policy = match get("BLACKSPIDER_LIMIT_POLICY").as_deref().map(str::trim) {
            Some("halt_writes") => LimitPolicy::HaltWrites,
            Some("rotate_and_prune") | Some("") | None => LimitPolicy::RotateAndPrune,
            Some(other) => {
                eprintln!("[config] unknown BLACKSPIDER_LIMIT_POLICY={other:?}; using rotate_and_prune");
                LimitPolicy::RotateAndPrune
            }
        };
        Self {
            max_file_bytes: u64_from_lookup(&get, "BLACKSPIDER_MAX_FILE_BYTES", DEFAULT_MAX_FILE_BYTES).max(1024),
            max_rotated_files: usize_from_lookup(&get, "BLACKSPIDER_MAX_ROTATED_FILES", DEFAULT_MAX_ROTATED_FILES),
            max_age_secs: u64_from_lookup(&get, "BLACKSPIDER_MAX_AGE_SECS", DEFAULT_MAX_AGE_SECS),
            raw_max_total_bytes: u64_from_lookup(&get, "BLACKSPIDER_RAW_MAX_TOTAL_BYTES", DEFAULT_RAW_MAX_TOTAL_BYTES)
                .max(4096),
            output_max_total_bytes: u64_from_lookup(
                &get,
                "BLACKSPIDER_OUTPUT_MAX_TOTAL_BYTES",
                DEFAULT_OUTPUT_MAX_TOTAL_BYTES,
            )
            .max(4096),
            limit_policy,
        }
    }
}

/// Where the honeypot writes its raw logs. Looks like an ordinary system folder,
/// because an intruder can see it. The honeypot relies on this default: setting
/// `BLACKSPIDER_LOG_DIR` in its container would show up in `env`.
/// Keep in sync with `honeypot/Dockerfile` and `docker-compose.yml`.
pub const DEFAULT_LOG_DIR: &str = "/var/log/sysstat";

pub struct Paths {
    pub honeypot_events: PathBuf,
    pub honeypot_syscalls: PathBuf,
    pub honeypot_auth: PathBuf,
    pub output_dir: PathBuf,
    pub embedding_model_dir: PathBuf,
    pub classifier: PathBuf,
    pub transition_matrix: PathBuf,
    pub mitre_bundle: PathBuf,
    /// Optional read-only Linux host firewall drop log path (agent-only, never in honeypot).
    pub firewall_log: Option<PathBuf>,
}

impl Paths {
    pub fn from_env() -> Self {
        let log_dir = path_from_env("BLACKSPIDER_LOG_DIR", DEFAULT_LOG_DIR);
        let firewall_log = std::env::var_os("BLACKSPIDER_FIREWALL_LOG")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self {
            honeypot_events: log_dir.join("events.jsonl"),
            honeypot_syscalls: log_dir.join("syscalls.jsonl"),
            honeypot_auth: log_dir.join("auth.jsonl"),
            output_dir: path_from_env("BLACKSPIDER_OUTPUT_DIR", "/agent/output"),
            embedding_model_dir: asset_path_from_env(
                "BLACKSPIDER_EMBEDDING_MODEL",
                "models/minilm",
                "assets/models/minilm",
            ),
            classifier: asset_path_from_env(
                "BLACKSPIDER_CLASSIFIER",
                "trained_models/classifier.json",
                "assets/trained_models/classifier.json",
            ),
            transition_matrix: asset_path_from_env(
                "BLACKSPIDER_TRANSITION_MATRIX",
                "data/transition_matrix.json",
                "assets/data/transition_matrix.json",
            ),
            mitre_bundle: asset_path_from_env(
                "BLACKSPIDER_MITRE_BUNDLE",
                "data/enterprise-attack.json",
                "assets/data/enterprise-attack.json",
            ),
            firewall_log,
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
        self.output_dir.join("clean_syscalls.jsonl")
    }

    pub fn command_telemetry(&self) -> PathBuf {
        self.output_dir.join("command_telemetry.jsonl")
    }

    pub fn network_attempts(&self) -> PathBuf {
        self.output_dir.join("network_attempts.jsonl")
    }

    pub fn auth_events(&self) -> PathBuf {
        self.output_dir.join("auth_events.jsonl")
    }

    pub fn detections(&self) -> PathBuf {
        self.output_dir.join("detections.jsonl")
    }

    pub fn intent_summary(&self) -> PathBuf {
        self.output_dir.join("intent_output_log.jsonl")
    }

    pub fn intent_full(&self) -> PathBuf {
        self.output_dir.join("intent_full_output.jsonl")
    }

    pub fn integrity_manifest(&self) -> PathBuf {
        self.output_dir.join("integrity_manifest.jsonl")
    }

    pub fn integrity_state(&self) -> PathBuf {
        self.state_dir().join("integrity.json")
    }

    pub fn storage_status(&self) -> PathBuf {
        self.output_dir.join("storage_status.json")
    }

    pub fn raw_storage_status(&self) -> PathBuf {
        self.honeypot_events
            .parent()
            .unwrap_or_else(|| std::path::Path::new(DEFAULT_LOG_DIR))
            .join(".storage_status.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_COMPOSE: &str = include_str!("../docker-compose.yml");
    const RESEARCH_COMPOSE: &str = include_str!("../docker-compose.research.yml");
    const HONEYPOT_DOCKERFILE: &str = include_str!("../honeypot/Dockerfile");
    const AGENT_DOCKERFILE: &str = include_str!("../Dockerfile");
    const EGRESS_FIREWALL: &str = include_str!("../deploy/egress-firewall.sh");

    fn service_block(compose: &str, service: &str) -> String {
        let header = format!("  {service}:");
        let mut lines = compose.lines();
        let mut in_service = false;
        let mut out = Vec::new();
        for line in &mut lines {
            if !in_service {
                if line.trim_end() == header {
                    in_service = true;
                }
                continue;
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                // Next top-level section or sibling service ends this service block.
                if !line.starts_with(' ') || (line.starts_with("  ") && !line.starts_with("   ")) {
                    break;
                }
            }
            out.push(line);
        }
        assert!(in_service, "missing service `{service}`");
        out.join("\n")
    }

    fn yaml_list(block: &str, key: &str) -> Vec<String> {
        let header = format!("    {key}:");
        let mut in_list = false;
        let mut items = Vec::new();
        for line in block.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !in_list {
                if line.trim_end() == header {
                    in_list = true;
                }
                continue;
            }
            if let Some(item) = line.strip_prefix("      - ") {
                items.push(item.trim().trim_matches('"').to_owned());
            } else if line.starts_with("    ") && !line.starts_with("     ") {
                break;
            }
        }
        items
    }

    fn has_service_line(block: &str, expected: &str) -> bool {
        block.lines().any(|l| l.trim() == expected)
    }

    fn normalize_ports_for_parity(compose: &str) -> String {
        let mut out = Vec::new();
        let mut skip_ports = false;
        for line in compose.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if line.trim_end() == "    ports:" {
                skip_ports = true;
                continue;
            }
            if skip_ports {
                if line.starts_with("      - ") {
                    continue;
                }
                skip_ports = false;
            }
            out.push(line);
        }
        out.join("\n")
    }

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
        assert!(HONEYPOT_DOCKERFILE.contains(&format!("mkdir -p {DEFAULT_LOG_DIR} ")));
        for compose in [DEFAULT_COMPOSE, RESEARCH_COMPOSE] {
            assert_eq!(compose.matches(&format!("honeypot_logs:{DEFAULT_LOG_DIR}")).count(), 2);
        }
    }

    #[test]
    fn default_compose_binds_ssh_to_loopback_only() {
        let honeypot = service_block(DEFAULT_COMPOSE, "honeypot");
        let ports = yaml_list(&honeypot, "ports");
        assert_eq!(ports, vec!["127.0.0.1:2222:22"]);
        assert!(!DEFAULT_COMPOSE.contains("0.0.0.0"));
    }

    #[test]
    fn research_compose_uses_explicit_non_loopback_binding() {
        let honeypot = service_block(RESEARCH_COMPOSE, "honeypot");
        let ports = yaml_list(&honeypot, "ports");
        assert_eq!(ports, vec!["${BLACKSPIDER_RESEARCH_BIND_IP:-0.0.0.0}:2222:22"]);
    }

    #[test]
    fn compose_profiles_stay_in_parity_except_ports() {
        assert_eq!(
            normalize_ports_for_parity(DEFAULT_COMPOSE),
            normalize_ports_for_parity(RESEARCH_COMPOSE),
            "default and research Compose profiles drifted outside ports"
        );
    }

    #[test]
    fn compose_profiles_enforce_hardening_and_isolation() {
        for (name, compose) in [
            ("docker-compose.yml", DEFAULT_COMPOSE),
            ("docker-compose.research.yml", RESEARCH_COMPOSE),
        ] {
            assert!(!compose.contains("docker.sock"), "{name} must not reference docker.sock");
            assert!(!compose.contains("privileged: true"), "{name} must not run privileged");

            let honeypot = service_block(compose, "honeypot");
            assert_eq!(yaml_list(&honeypot, "cap_drop"), vec!["ALL"], "{name} honeypot cap_drop");
            let caps = yaml_list(&honeypot, "cap_add");
            assert!(caps.iter().any(|c| c == "SYS_PTRACE"), "{name} needs SYS_PTRACE for strace");
            for forbidden in ["NET_RAW", "MKNOD", "SETFCAP", "SETPCAP", "FSETID", "SYS_ADMIN", "NET_ADMIN"] {
                assert!(!caps.iter().any(|c| c == forbidden), "{name} honeypot must drop {forbidden}");
            }
            assert!(yaml_list(&honeypot, "security_opt").contains(&"no-new-privileges:true".into()));
            assert!(has_service_line(&honeypot, "read_only: true"), "{name} honeypot must be read_only");
            assert!(has_service_line(&honeypot, "restart: unless-stopped"));
            for limit in ["cpus:", "mem_limit:", "memswap_limit:", "pids_limit:", "ulimits:", "shm_size:"] {
                assert!(honeypot.contains(limit), "{name} honeypot missing {limit}");
            }
            assert_eq!(yaml_list(&honeypot, "dns"), vec!["192.0.2.53"], "{name} must sinkhole Docker DNS");
            assert_eq!(yaml_list(&honeypot, "dns_search"), vec!["invalid"]);
            let dns_opt = yaml_list(&honeypot, "dns_opt");
            assert!(dns_opt.contains(&"timeout:1".into()) && dns_opt.contains(&"attempts:1".into()));
            let sysctls = yaml_list(&honeypot, "sysctls");
            assert!(sysctls.contains(&"net.ipv6.conf.all.disable_ipv6=1".into()));
            assert!(sysctls.contains(&"net.ipv6.conf.default.disable_ipv6=1".into()));

            for net_setting in [
                "enable_ipv6: false",
                "com.docker.network.bridge.name: br-honeynet",
                r#"com.docker.network.bridge.enable_icc: "false""#,
                r#"com.docker.network.bridge.enable_ip_masquerade: "false""#,
                "subnet: 172.30.99.0/24",
                "gateway: 172.30.99.1",
            ] {
                assert!(compose.contains(net_setting), "{name} missing network containment `{net_setting}`");
            }

            let tmpfs = yaml_list(&honeypot, "tmpfs");
            for prefix in ["/run:", "/tmp:", "/var/tmp:", "/home/deploy:"] {
                assert!(tmpfs.iter().any(|t| t.starts_with(prefix)), "{name} honeypot missing tmpfs {prefix}");
            }
            assert!(!tmpfs.iter().any(|t| t.starts_with("/dev/shm:")), "use shm_size instead of tmpfs /dev/shm");

            // Honeypot must never mount host paths; only named volumes are allowed.
            let hp_vols = yaml_list(&honeypot, "volumes");
            assert_eq!(hp_vols.len(), 2, "{name} honeypot volumes: {hp_vols:?}");
            for vol in &hp_vols {
                let source = vol.split(':').next().unwrap_or("");
                assert!(
                    !source.starts_with('/') && !source.starts_with('.') && !source.starts_with('~'),
                    "{name} honeypot must not mount host path: {vol}"
                );
            }

            let agent = service_block(compose, "comm-agent");
            assert!(
                !honeypot.contains("BLACKSPIDER_INTEGRITY_KEY"),
                "{name} honeypot must not hold the integrity HMAC key"
            );
            assert!(
                agent.contains("BLACKSPIDER_OUTPUT_MAX_TOTAL_BYTES"),
                "{name} agent missing retention budget env"
            );
            assert!(has_service_line(&agent, "network_mode: none"), "{name} agent must stay network-isolated");
            assert_eq!(yaml_list(&agent, "cap_drop"), vec!["ALL"], "{name} agent cap_drop");
            assert!(yaml_list(&agent, "cap_add").is_empty(), "{name} agent must add no capabilities");
            assert!(yaml_list(&agent, "security_opt").contains(&"no-new-privileges:true".into()));
            assert!(has_service_line(&agent, "read_only: true"), "{name} agent must be read_only");
            assert!(has_service_line(&agent, "restart: unless-stopped"));
            assert!(yaml_list(&agent, "tmpfs").iter().any(|t| t.starts_with("/tmp:")));
            for limit in ["cpus:", "mem_limit:", "memswap_limit:", "pids_limit:", "ulimits:"] {
                assert!(agent.contains(limit), "{name} agent missing {limit}");
            }
            let agent_vols = yaml_list(&agent, "volumes");
            assert!(
                agent_vols.contains(&format!("honeypot_logs:{DEFAULT_LOG_DIR}:ro")),
                "{name} agent must mount honeypot_logs read-only"
            );
        }
    }

    #[test]
    fn dockerfiles_enforce_expected_users_and_sshd_hardening() {
        for setting in [
            "AddressFamily inet",
            "AllowUsers deploy",
            "PermitRootLogin no",
            "PubkeyAuthentication no",
            "AllowTcpForwarding no",
            "AllowStreamLocalForwarding no",
            "AllowAgentForwarding no",
            "X11Forwarding no",
            "PermitTunnel no",
            "GatewayPorts no",
            "MaxAuthTries 4",
            "MaxStartups 10:30:30",
            "UsePAM yes",
            "SyslogFacility AUTH",
            "LogLevel VERBOSE",
        ] {
            assert!(HONEYPOT_DOCKERFILE.contains(setting), "honeypot/Dockerfile missing sshd {setting}");
        }
        assert!(HONEYPOT_DOCKERFILE.contains("groupadd --gid 1000 deploy"));
        assert!(HONEYPOT_DOCKERFILE.contains("useradd --uid 1000 --gid 1000"));
        assert!(HONEYPOT_DOCKERFILE.contains("mkdir -p /run/sshd"));
        assert!(HONEYPOT_DOCKERFILE.contains("chmod 0662 /var/log/sysstat/events.jsonl /var/log/sysstat/syscalls.jsonl"));
        assert!(HONEYPOT_DOCKERFILE.contains("chmod 0640 /var/log/sysstat/auth.jsonl"));
        assert!(HONEYPOT_DOCKERFILE.contains("/usr/local/bin/auth-logger"));
        assert!(HONEYPOT_DOCKERFILE.contains("exec /usr/sbin/sshd -D\""));
        assert!(!HONEYPOT_DOCKERFILE.contains("sshd -D -e"));
        assert!(AGENT_DOCKERFILE.contains("--uid 10001 --gid 10001 agent"));
        assert!(AGENT_DOCKERFILE.contains("USER agent"));
    }

    #[test]
    fn egress_firewall_script_enforces_bridge_containment_and_emergency_stop() {
        for expected in [
            "br-honeynet",
            "172.30.99.0/24",
            "192.0.2.53",
            "DOCKER-USER",
            "INPUT",
            "--sport 22 -m conntrack --ctstate ESTABLISHED",
            "BLACKSPIDER_EGRESS_DROP:",
            "-j DROP",
            "emergency-stop)",
            "verify)",
            "docker network disconnect -f",
        ] {
            assert!(EGRESS_FIREWALL.contains(expected), "deploy/egress-firewall.sh missing `{expected}`");
        }
    }

    #[test]
    fn retention_config_uses_safe_defaults_overrides_and_fallbacks() {
        let defaults = RetentionConfig::from_lookup(|_| None);
        assert_eq!(defaults, RetentionConfig::default());
        assert_eq!(defaults.max_file_bytes, DEFAULT_MAX_FILE_BYTES);
        assert_eq!(defaults.max_rotated_files, DEFAULT_MAX_ROTATED_FILES);
        assert_eq!(defaults.max_age_secs, DEFAULT_MAX_AGE_SECS);
        assert_eq!(defaults.raw_max_total_bytes, DEFAULT_RAW_MAX_TOTAL_BYTES);
        assert_eq!(defaults.output_max_total_bytes, DEFAULT_OUTPUT_MAX_TOTAL_BYTES);
        assert_eq!(defaults.limit_policy, LimitPolicy::RotateAndPrune);

        let overridden = RetentionConfig::from_lookup(|k| match k {
            "BLACKSPIDER_MAX_FILE_BYTES" => Some("8192".into()),
            "BLACKSPIDER_MAX_ROTATED_FILES" => Some("12".into()),
            "BLACKSPIDER_MAX_AGE_SECS" => Some("86400".into()),
            "BLACKSPIDER_RAW_MAX_TOTAL_BYTES" => Some("65536".into()),
            "BLACKSPIDER_OUTPUT_MAX_TOTAL_BYTES" => Some("131072".into()),
            "BLACKSPIDER_LIMIT_POLICY" => Some("halt_writes".into()),
            _ => None,
        });
        assert_eq!(overridden.max_file_bytes, 8192);
        assert_eq!(overridden.max_rotated_files, 12);
        assert_eq!(overridden.max_age_secs, 86400);
        assert_eq!(overridden.raw_max_total_bytes, 65536);
        assert_eq!(overridden.output_max_total_bytes, 131072);
        assert_eq!(overridden.limit_policy, LimitPolicy::HaltWrites);

        let fallback = RetentionConfig::from_lookup(|k| match k {
            "BLACKSPIDER_MAX_FILE_BYTES" => Some("not-a-number".into()),
            "BLACKSPIDER_MAX_ROTATED_FILES" => Some("-3".into()),
            "BLACKSPIDER_MAX_AGE_SECS" => Some("".into()),
            "BLACKSPIDER_RAW_MAX_TOTAL_BYTES" => Some("128".into()),
            "BLACKSPIDER_OUTPUT_MAX_TOTAL_BYTES" => Some("bad".into()),
            "BLACKSPIDER_LIMIT_POLICY" => Some("drop_everything".into()),
            _ => None,
        });
        assert_eq!(fallback.max_file_bytes, DEFAULT_MAX_FILE_BYTES);
        assert_eq!(fallback.max_rotated_files, DEFAULT_MAX_ROTATED_FILES);
        assert_eq!(fallback.max_age_secs, DEFAULT_MAX_AGE_SECS);
        assert_eq!(fallback.raw_max_total_bytes, 4096); // clamped floor
        assert_eq!(fallback.output_max_total_bytes, DEFAULT_OUTPUT_MAX_TOTAL_BYTES);
        assert_eq!(fallback.limit_policy, LimitPolicy::RotateAndPrune);
    }

    #[test]
    fn persona_staging_adds_no_packages_privileges_or_login_users() {
        // Ensure no extra packages were installed merely for decoy realism.
        let expected_pkgs = [
            "openssh-server",
            "strace",
            "sudo",
            "iputils-ping",
            "net-tools",
            "curl",
            "wget",
            "nmap",
            "netcat-traditional",
            "dnsutils",
            "vim",
            "nano",
            "less",
            "procps",
            "lsof",
            "tcpdump",
            "iproute2",
            "build-essential",
            "python3",
            "git",
        ];
        let install_block = HONEYPOT_DOCKERFILE
            .split("apt install -y")
            .nth(1)
            .and_then(|s| s.split("&& rm -rf").next())
            .expect("missing apt install block in honeypot/Dockerfile");
        let installed: Vec<&str> = install_block
            .lines()
            .map(|l| l.trim().trim_end_matches('\\').trim())
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(installed, expected_pkgs);

        // Extra persona accounts must never get interactive login shells or SSH access.
        for user in ["svc_web", "ops", "postgres"] {
            assert!(
                HONEYPOT_DOCKERFILE.contains("-s /usr/sbin/nologin") && HONEYPOT_DOCKERFILE.contains(user),
                "missing non-login account `{user}`"
            );
        }
        assert!(HONEYPOT_DOCKERFILE.contains("/var/www/northstar-web/releases/2026-11-18"));
        assert!(HONEYPOT_DOCKERFILE.contains("/etc/nginx/sites-enabled/northstar.conf"));
        assert!(HONEYPOT_DOCKERFILE.contains("/var/log/nginx/access.log"));
        assert!(HONEYPOT_DOCKERFILE.contains("/var/log/northstar/worker.log"));
    }

    #[test]
    fn network_telemetry_oracle_isolation_invariants_hold() {
        assert!(!HONEYPOT_DOCKERFILE.contains("BLACKSPIDER_FIREWALL_LOG"));
        for (name, compose) in [
            ("docker-compose.yml", DEFAULT_COMPOSE),
            ("docker-compose.research.yml", RESEARCH_COMPOSE),
        ] {
            let honeypot = service_block(compose, "honeypot");
            assert!(!honeypot.contains("agent_output"), "{name} honeypot must not see agent_output");
            assert!(!honeypot.contains("BLACKSPIDER_INTEGRITY_KEY"));
            assert!(!honeypot.contains("BLACKSPIDER_FIREWALL_LOG"));

            let agent = service_block(compose, "comm-agent");
            assert!(has_service_line(&agent, "network_mode: none"));
            assert!(!agent.contains("ports:"), "{name} comm-agent must not publish any telemetry API port");
        }
        assert!(HONEYPOT_DOCKERFILE.contains("chmod 0640 /var/log/sysstat/auth.jsonl /var/log/sysstat/.storage_status.json"));
        assert!(HONEYPOT_DOCKERFILE.contains("chmod 0711 /var/log/sysstat"));
    }
}
