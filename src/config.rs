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
    pub honeypot_auth: PathBuf,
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
            honeypot_syscalls: log_dir.join("syscalls.jsonl"),
            honeypot_auth: log_dir.join("auth.jsonl"),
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
}
