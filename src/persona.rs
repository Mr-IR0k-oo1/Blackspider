//! Coherent, strictly non-operational "small production web server" decoy persona.
//!
//! Design goals:
//! - Improve realism across filesystem fixtures, host users, logs, and high-risk
//!   read-only enumeration commands without adding attacker tooling or container privileges.
//! - Keep every response deterministic and strictly separate simulated responses from
//!   real `/bin/bash` execution in telemetry (`TraceStatus::SimulatedPersona`).
//! - Never include reusable credentials, API keys, private SSH keys, cloud tokens,
//!   or reachable internal/external endpoints.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaUser {
    pub name: &'static str,
    pub uid: u32,
    pub gid: u32,
    pub home: &'static str,
    pub shell: &'static str,
    pub can_ssh: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaService {
    pub unit: &'static str,
    pub aliases: &'static [&'static str],
    pub description: &'static str,
    pub main_pid: u32,
    pub user: &'static str,
    pub memory: &'static str,
    pub exec_line: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaProcess {
    pub pid: u32,
    pub ppid: u32,
    pub user: &'static str,
    pub cpu: &'static str,
    pub mem: &'static str,
    pub vsz_kb: u32,
    pub rss_kb: u32,
    pub tty: &'static str,
    pub stat: &'static str,
    pub start: &'static str,
    pub time: &'static str,
    pub cmd: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaSocket {
    pub proto: &'static str,
    pub local_addr: &'static str,
    pub peer_addr: &'static str,
    pub process: &'static str,
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaMount {
    pub device: &'static str,
    pub fs_type: &'static str,
    pub mount_point: &'static str,
    pub size_h: &'static str,
    pub used_h: &'static str,
    pub avail_h: &'static str,
    pub use_pct: &'static str,
    pub blocks_1k: u64,
    pub used_1k: u64,
    pub avail_1k: u64,
    pub opts: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPersona {
    pub name: &'static str,
    pub hostname: &'static str,
    pub fqdn: &'static str,
    pub domain: &'static str,
    pub os_pretty: &'static str,
    pub kernel_release: &'static str,
    pub host_ip: &'static str,
    pub uptime_days: u32,
    pub sample_clock: &'static str,
    pub users: Vec<PersonaUser>,
    pub services: Vec<PersonaService>,
    pub processes: Vec<PersonaProcess>,
    pub sockets: Vec<PersonaSocket>,
    pub mounts: Vec<PersonaMount>,
}

/// Static fixture payloads baked into the honeypot image at build/startup time.
pub fn bundled_fixtures() -> [(&'static str, &'static str); 10] {
    [
        ("deploy/persona/home/NOTES.txt", include_str!("../deploy/persona/home/NOTES.txt")),
        ("deploy/persona/home/dot_env.example", include_str!("../deploy/persona/home/dot_env.example")),
        ("deploy/persona/home/dot_bash_history", include_str!("../deploy/persona/home/dot_bash_history")),
        ("deploy/persona/home/ssh_config", include_str!("../deploy/persona/home/ssh_config")),
        ("deploy/persona/home/deploy-status.sh", include_str!("../deploy/persona/home/deploy-status.sh")),
        ("deploy/persona/nginx/northstar.conf", include_str!("../deploy/persona/nginx/northstar.conf")),
        ("deploy/persona/www/app.py", include_str!("../deploy/persona/www/app.py")),
        ("deploy/persona/logs/nginx_access.log", include_str!("../deploy/persona/logs/nginx_access.log")),
        ("deploy/persona/logs/nginx_error.log", include_str!("../deploy/persona/logs/nginx_error.log")),
        ("deploy/persona/logs/worker.log", include_str!("../deploy/persona/logs/worker.log")),
    ]
}

impl ServerPersona {
    /// Deterministic "small production web server" fixture (`web-prod-01.northstar-web.example`).
    pub fn default_web_server() -> Self {
        Self {
            name: "small-production-web-server",
            hostname: "web-prod-01",
            fqdn: "web-prod-01.northstar-web.example",
            domain: "northstar-web.example",
            os_pretty: "Ubuntu 22.04.4 LTS",
            kernel_release: "5.15.0-113-generic",
            host_ip: "198.51.100.10",
            uptime_days: 42,
            sample_clock: "08:19:42",
            users: vec![
                PersonaUser {
                    name: "deploy",
                    uid: 1000,
                    gid: 1000,
                    home: "/home/deploy",
                    shell: "/usr/local/bin/bash",
                    can_ssh: true,
                },
                PersonaUser {
                    name: "www-data",
                    uid: 33,
                    gid: 33,
                    home: "/var/www",
                    shell: "/usr/sbin/nologin",
                    can_ssh: false,
                },
                PersonaUser {
                    name: "svc_web",
                    uid: 1010,
                    gid: 1010,
                    home: "/var/www/northstar-web",
                    shell: "/usr/sbin/nologin",
                    can_ssh: false,
                },
                PersonaUser {
                    name: "ops",
                    uid: 1011,
                    gid: 1011,
                    home: "/home/ops",
                    shell: "/usr/sbin/nologin",
                    can_ssh: false,
                },
                PersonaUser {
                    name: "postgres",
                    uid: 1012,
                    gid: 1012,
                    home: "/var/lib/postgresql",
                    shell: "/usr/sbin/nologin",
                    can_ssh: false,
                },
            ],
            services: vec![
                PersonaService {
                    unit: "ssh",
                    aliases: &["sshd"],
                    description: "OpenBSD Secure Shell server",
                    main_pid: 612,
                    user: "root",
                    memory: "6.4M",
                    exec_line: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
                },
                PersonaService {
                    unit: "nginx",
                    aliases: &[],
                    description: "A high performance web server and a reverse proxy server",
                    main_pid: 914,
                    user: "root",
                    memory: "14.2M",
                    exec_line: "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;",
                },
                PersonaService {
                    unit: "northstar-api",
                    aliases: &["northstar"],
                    description: "NorthStar Customer Portal Gunicorn API",
                    main_pid: 942,
                    user: "svc_web",
                    memory: "118.4M",
                    exec_line: "/var/www/northstar-web/venv/bin/gunicorn --workers 2 --bind 127.0.0.1:8000 app:create_app",
                },
                PersonaService {
                    unit: "postgresql",
                    aliases: &["postgresql@14-main", "postgres"],
                    description: "PostgreSQL Cluster 14-main",
                    main_pid: 812,
                    user: "postgres",
                    memory: "64.8M",
                    exec_line: "/usr/lib/postgresql/14/bin/postgres -D /var/lib/postgresql/14/main",
                },
                PersonaService {
                    unit: "cron",
                    aliases: &["crond"],
                    description: "Regular background program processing daemon",
                    main_pid: 590,
                    user: "root",
                    memory: "3.1M",
                    exec_line: "/usr/sbin/cron -f -P",
                },
            ],
            processes: vec![
                PersonaProcess {
                    pid: 1,
                    ppid: 0,
                    user: "root",
                    cpu: "0.0",
                    mem: "0.5",
                    vsz_kb: 168940,
                    rss_kb: 11280,
                    tty: "?",
                    stat: "Ss",
                    start: "Oct21",
                    time: "0:18",
                    cmd: "/sbin/init splash",
                },
                PersonaProcess {
                    pid: 412,
                    ppid: 1,
                    user: "root",
                    cpu: "0.0",
                    mem: "0.7",
                    vsz_kb: 49210,
                    rss_kb: 14920,
                    tty: "?",
                    stat: "Ss",
                    start: "Oct21",
                    time: "0:09",
                    cmd: "/lib/systemd/systemd-journald",
                },
                PersonaProcess {
                    pid: 590,
                    ppid: 1,
                    user: "root",
                    cpu: "0.0",
                    mem: "0.1",
                    vsz_kb: 6812,
                    rss_kb: 3180,
                    tty: "?",
                    stat: "Ss",
                    start: "Oct21",
                    time: "0:04",
                    cmd: "/usr/sbin/cron -f -P",
                },
                PersonaProcess {
                    pid: 612,
                    ppid: 1,
                    user: "root",
                    cpu: "0.0",
                    mem: "0.3",
                    vsz_kb: 15432,
                    rss_kb: 6420,
                    tty: "?",
                    stat: "Ss",
                    start: "Oct21",
                    time: "0:03",
                    cmd: "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
                },
                PersonaProcess {
                    pid: 812,
                    ppid: 1,
                    user: "postgres",
                    cpu: "0.1",
                    mem: "3.1",
                    vsz_kb: 214560,
                    rss_kb: 66340,
                    tty: "?",
                    stat: "Ss",
                    start: "Oct21",
                    time: "2:14",
                    cmd: "/usr/lib/postgresql/14/bin/postgres -D /var/lib/postgresql/14/main -c config_file=/etc/postgresql/14/main/postgresql.conf",
                },
                PersonaProcess {
                    pid: 914,
                    ppid: 1,
                    user: "root",
                    cpu: "0.0",
                    mem: "0.2",
                    vsz_kb: 55280,
                    rss_kb: 4120,
                    tty: "?",
                    stat: "Ss",
                    start: "Oct21",
                    time: "0:01",
                    cmd: "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;",
                },
                PersonaProcess {
                    pid: 915,
                    ppid: 914,
                    user: "www-data",
                    cpu: "0.1",
                    mem: "0.5",
                    vsz_kb: 56140,
                    rss_kb: 10240,
                    tty: "?",
                    stat: "S",
                    start: "Oct21",
                    time: "0:41",
                    cmd: "nginx: worker process",
                },
                PersonaProcess {
                    pid: 942,
                    ppid: 1,
                    user: "svc_web",
                    cpu: "0.1",
                    mem: "1.9",
                    vsz_kb: 112400,
                    rss_kb: 39800,
                    tty: "?",
                    stat: "Ss",
                    start: "Oct21",
                    time: "1:08",
                    cmd: "/var/www/northstar-web/venv/bin/python3 /var/www/northstar-web/venv/bin/gunicorn --workers 2 --bind 127.0.0.1:8000 app:create_app",
                },
                PersonaProcess {
                    pid: 945,
                    ppid: 942,
                    user: "svc_web",
                    cpu: "0.2",
                    mem: "2.8",
                    vsz_kb: 148200,
                    rss_kb: 59120,
                    tty: "?",
                    stat: "S",
                    start: "Oct21",
                    time: "1:52",
                    cmd: "/var/www/northstar-web/venv/bin/python3 /var/www/northstar-web/venv/bin/gunicorn --workers 2 --bind 127.0.0.1:8000 app:create_app",
                },
                PersonaProcess {
                    pid: 946,
                    ppid: 942,
                    user: "svc_web",
                    cpu: "0.2",
                    mem: "2.8",
                    vsz_kb: 147980,
                    rss_kb: 58960,
                    tty: "?",
                    stat: "S",
                    start: "Oct21",
                    time: "1:49",
                    cmd: "/var/www/northstar-web/venv/bin/python3 /var/www/northstar-web/venv/bin/gunicorn --workers 2 --bind 127.0.0.1:8000 app:create_app",
                },
            ],
            sockets: vec![
                PersonaSocket { proto: "tcp", local_addr: "0.0.0.0:22", peer_addr: "0.0.0.0:*", process: "sshd", pid: 612 },
                PersonaSocket { proto: "tcp", local_addr: "0.0.0.0:80", peer_addr: "0.0.0.0:*", process: "nginx", pid: 914 },
                PersonaSocket { proto: "tcp", local_addr: "0.0.0.0:443", peer_addr: "0.0.0.0:*", process: "nginx", pid: 914 },
                PersonaSocket { proto: "tcp", local_addr: "127.0.0.1:8000", peer_addr: "0.0.0.0:*", process: "gunicorn", pid: 942 },
                PersonaSocket { proto: "tcp", local_addr: "127.0.0.1:5432", peer_addr: "0.0.0.0:*", process: "postgres", pid: 812 },
            ],
            mounts: vec![
                PersonaMount {
                    device: "/dev/vda1",
                    fs_type: "ext4",
                    mount_point: "/",
                    size_h: "39G",
                    used_h: "12G",
                    avail_h: "25G",
                    use_pct: "33%",
                    blocks_1k: 40629168,
                    used_1k: 12582912,
                    avail_1k: 25949104,
                    opts: "rw,relatime,discard,errors=remount-ro",
                },
                PersonaMount {
                    device: "/dev/vda15",
                    fs_type: "vfat",
                    mount_point: "/boot/efi",
                    size_h: "105M",
                    used_h: "6.1M",
                    avail_h: "99M",
                    use_pct: "6%",
                    blocks_1k: 106858,
                    used_1k: 6232,
                    avail_1k: 100626,
                    opts: "rw,relatime,fmask=0077,dmask=0077",
                },
                PersonaMount {
                    device: "tmpfs",
                    fs_type: "tmpfs",
                    mount_point: "/run",
                    size_h: "198M",
                    used_h: "1.4M",
                    avail_h: "197M",
                    use_pct: "1%",
                    blocks_1k: 202752,
                    used_1k: 1420,
                    avail_1k: 201332,
                    opts: "rw,nosuid,nodev,noexec,relatime,size=202752k,mode=755",
                },
                PersonaMount {
                    device: "tmpfs",
                    fs_type: "tmpfs",
                    mount_point: "/dev/shm",
                    size_h: "990M",
                    used_h: "0",
                    avail_h: "990M",
                    use_pct: "0%",
                    blocks_1k: 1013760,
                    used_1k: 0,
                    avail_1k: 1013760,
                    opts: "rw,nosuid,nodev",
                },
            ],
        }
    }

    pub fn find_service(&self, raw_unit: &str) -> Option<&PersonaService> {
        let norm = raw_unit.strip_suffix(".service").unwrap_or(raw_unit);
        self.services
            .iter()
            .find(|s| s.unit == norm || s.aliases.contains(&norm))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SessionView<'a> {
    pub user: &'a str,
    pub host: &'a str,
    pub src_ip: Option<&'a str>,
    pub src_port: Option<u16>,
    pub tty: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedResponse {
    pub stdout: String,
    pub exit_code: i32,
    pub category: &'static str,
}

fn has_shell_metacharacters(cmd: &str) -> bool {
    cmd.contains(|c: char| ";|&<>`$(){}[]*?\"'\\\r\n".contains(c))
}

/// Returns a deterministic controlled response for a narrow set of high-risk
/// read-only enumeration commands, or `None` so execution proceeds in `/bin/bash`.
pub fn try_simulate_command(
    cmd: &str,
    persona: &ServerPersona,
    session: &SessionView<'_>,
) -> Option<SimulatedResponse> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || has_shell_metacharacters(trimmed) {
        return None;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let (&head, args) = parts.split_first()?;

    let normalized = parts.join(" ");
    match head {
        "ps" => simulate_ps(args, persona, session, &normalized),
        "ss" => simulate_ss(args, persona, session),
        "netstat" => simulate_netstat(args, persona, session),
        "systemctl" => simulate_systemctl(args, persona),
        "service" => simulate_service(args, persona),
        "df" => simulate_df(args, persona),
        "mount" => simulate_mount(args, persona),
        "uptime" => simulate_uptime(args, persona),
        "w" => simulate_w(args, persona, session),
        "who" => simulate_who(args, persona, session),
        "last" => simulate_last(args, persona, session),
        _ => None,
    }
}

fn simulate_ps(
    args: &[&str],
    persona: &ServerPersona,
    session: &SessionView<'_>,
    cmd_line: &str,
) -> Option<SimulatedResponse> {
    let is_ef = matches!(args, ["-ef"] | ["-e"] | ["-f"] | ["-efw"] | ["ef"]);
    let is_aux = args.is_empty()
        || matches!(
            args,
            ["aux"] | ["-aux"] | ["auxww"] | ["-auxww"] | ["-eF"]
        );
    if !is_ef && !is_aux {
        return None;
    }

    let mut out = String::new();
    let sess_ssh = format!("sshd: {}@{}", session.user, session.tty);
    if args == ["-ef"] || args == ["-eF"] {
        out.push_str("UID          PID    PPID  C STIME TTY          TIME CMD\n");
        for p in &persona.processes {
            out.push_str(&format!(
                "{:<12} {:>3} {:>7}  0 {:<5} {:<8} {:>8} {}\n",
                p.user, p.pid, p.ppid, p.start, p.tty, p.time, p.cmd
            ));
        }
        out.push_str(&format!(
            "{:<12} {:>3} {:>7}  0 {:<5} {:<8} {:>8} {}\n",
            "root", 1420, 612, persona.sample_clock, "?", "00:00:00", sess_ssh
        ));
        out.push_str(&format!(
            "{:<12} {:>3} {:>7}  0 {:<5} {:<8} {:>8} {}\n",
            session.user, 1428, 1420, persona.sample_clock, session.tty, "00:00:00", "-bash"
        ));
        out.push_str(&format!(
            "{:<12} {:>3} {:>7}  0 {:<5} {:<8} {:>8} {}\n",
            session.user, 1441, 1428, persona.sample_clock, session.tty, "00:00:00", cmd_line
        ));
    } else if is_ef || args.is_empty() {
        out.push_str("    PID TTY          TIME CMD\n");
        if args.is_empty() {
            out.push_str("   1428 pts/0    00:00:00 bash\n");
            out.push_str(&format!("   1441 pts/0    00:00:00 {cmd_line}\n"));
        } else {
            for p in &persona.processes {
                let short = p.cmd.split_whitespace().next().unwrap_or(p.cmd);
                let base = short.rsplit('/').next().unwrap_or(short);
                out.push_str(&format!("{:>7} {:<8} {:>8} {}\n", p.pid, p.tty, p.time, base));
            }
            out.push_str("   1428 pts/0    00:00:00 bash\n");
            out.push_str("   1441 pts/0    00:00:00 ps\n");
        }
    } else {
        out.push_str("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n");
        for p in &persona.processes {
            out.push_str(&format!(
                "{:<11} {:>4} {:>4} {:>4} {:>6} {:>5} {:<8} {:<4} {:<6} {:>5} {}\n",
                p.user, p.pid, p.cpu, p.mem, p.vsz_kb, p.rss_kb, p.tty, p.stat, p.start, p.time, p.cmd
            ));
        }
        out.push_str(&format!(
            "{:<11} {:>4}  0.0  0.2  15820  5240 {:<8} {:<4} {:<6} {:>5} {}\n",
            "root", 1420, "?", "Ss", persona.sample_clock, "0:00", sess_ssh
        ));
        out.push_str(&format!(
            "{:<11} {:>4}  0.0  0.1   8640  3420 {:<8} {:<4} {:<6} {:>5} -bash\n",
            session.user, 1428, session.tty, "Ss", persona.sample_clock, "0:00"
        ));
        out.push_str(&format!(
            "{:<11} {:>4}  0.0  0.1   9120  2860 {:<8} {:<4} {:<6} {:>5} {}\n",
            session.user, 1441, session.tty, "R+", persona.sample_clock, "0:00", cmd_line
        ));
    }

    Some(SimulatedResponse { stdout: out, exit_code: 0, category: "process_enum" })
}

fn format_ss_process(process: &str, pid: u32) -> String {
    format!("users:((\"{process}\",pid={pid},fd=6))")
}

fn simulate_ss(
    args: &[&str],
    persona: &ServerPersona,
    session: &SessionView<'_>,
) -> Option<SimulatedResponse> {
    let valid_flag = |a: &str| {
        matches!(
            a,
            "-tlnp" | "-tulnp" | "-tulpn" | "-lntp" | "-lnpt" | "-tln" | "-tuln" | "-an" | "-ant" | "-tnp" | "-a"
        )
    };
    if !args.iter().all(|a| valid_flag(a)) {
        return None;
    }
    let show_estab = args.iter().any(|a| matches!(*a, "-an" | "-ant" | "-a"));
    let show_proc = args.iter().any(|a| a.contains('p'));

    let mut out = String::from(
        "Netid State  Recv-Q Send-Q Local Address:Port   Peer Address:Port  Process\n",
    );
    for s in &persona.sockets {
        let proc_col = if show_proc { format_ss_process(s.process, s.pid) } else { String::new() };
        out.push_str(
            format!(
                "{:<5} LISTEN 0      128    {:<18} {:<18} {}\n",
                s.proto, s.local_addr, s.peer_addr, proc_col
            )
            .trim_end(),
        );
        out.push('\n');
    }
    if show_estab {
        let peer = format!(
            "{}:{}",
            session.src_ip.unwrap_or("198.51.100.14"),
            session.src_port.unwrap_or(52418)
        );
        let local = format!("{}:22", persona.host_ip);
        let proc_col = if show_proc { format_ss_process("sshd", 1420) } else { String::new() };
        out.push_str(
            format!("tcp   ESTAB  0      0      {local:<18} {peer:<18} {proc_col}").trim_end(),
        );
        out.push('\n');
    }

    Some(SimulatedResponse { stdout: out, exit_code: 0, category: "socket_enum" })
}

fn simulate_netstat(
    args: &[&str],
    persona: &ServerPersona,
    session: &SessionView<'_>,
) -> Option<SimulatedResponse> {
    let valid = args.is_empty()
        || args.iter().all(|a| {
            matches!(
                *a,
                "-an" | "-ant" | "-ano" | "-tulpn" | "-tulnp" | "-tlpn" | "-lntp" | "-plnt" | "-tlnp" | "-tuln" | "-tln"
            )
        });
    if !valid {
        return None;
    }
    let show_estab = args.is_empty() || args.iter().any(|a| matches!(*a, "-an" | "-ant" | "-ano"));
    let show_proc = args.iter().any(|a| a.contains('p'));

    let mut out = String::from(
        "Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n",
    );
    for s in &persona.sockets {
        let pid_prog = if show_proc { format!("{}/{}", s.pid, s.process) } else { "-".into() };
        out.push_str(&format!(
            "{:<5} {:>6} {:>6} {:<23} {:<23} {:<11} {}\n",
            s.proto, 0, 0, s.local_addr, s.peer_addr, "LISTEN", pid_prog
        ));
    }
    if show_estab {
        let peer = format!(
            "{}:{}",
            session.src_ip.unwrap_or("198.51.100.14"),
            session.src_port.unwrap_or(52418)
        );
        let local = format!("{}:22", persona.host_ip);
        let pid_prog = if show_proc { "1420/sshd" } else { "-" };
        out.push_str(&format!(
            "tcp        0      0 {local:<23} {peer:<23} ESTABLISHED {pid_prog}\n"
        ));
    }

    Some(SimulatedResponse { stdout: out, exit_code: 0, category: "socket_enum" })
}

fn simulate_systemctl(args: &[&str], persona: &ServerPersona) -> Option<SimulatedResponse> {
    match args {
        []
        | ["list-units"]
        | ["list-units", "--type=service"]
        | ["list-units", "--type=service", "--state=running"] => {
            let mut out = String::from("  UNIT                   LOAD   ACTIVE SUB     DESCRIPTION\n");
            for s in &persona.services {
                out.push_str(&format!(
                    "  {:<22} loaded active running {}\n",
                    format!("{}.service", s.unit),
                    s.description
                ));
            }
            out.push_str(&format!(
                "\n{} loaded units listed.\n",
                persona.services.len()
            ));
            Some(SimulatedResponse { stdout: out, exit_code: 0, category: "service_enum" })
        }
        ["status"] => {
            let mut out = format!(
                "● {}\n    State: running\n     Jobs: 0 queued\n   Failed: 0 units\n    Since: Tue 2026-10-21 02:01:24 UTC; {} days ago\n  systemd: 249.11-0ubuntu3.12\n",
                persona.hostname, persona.uptime_days
            );
            for s in &persona.services {
                out.push_str(&format!("  └─{}.service ({})\n", s.unit, s.main_pid));
            }
            Some(SimulatedResponse { stdout: out, exit_code: 0, category: "service_enum" })
        }
        ["status", unit] => {
            if let Some(svc) = persona.find_service(unit) {
                let out = format!(
                    "● {}.service - {}\n     Loaded: loaded (/lib/systemd/system/{}.service; enabled; vendor preset: enabled)\n     Active: active (running) since Tue 2026-10-21 02:01:26 UTC; {} days ago\n   Main PID: {} ({})\n     Memory: {}\n     CGroup: /system.slice/{}.service\n             └─{} {}\n",
                    svc.unit,
                    svc.description,
                    svc.unit,
                    persona.uptime_days,
                    svc.main_pid,
                    svc.exec_line.split_whitespace().next().unwrap_or(svc.unit),
                    svc.memory,
                    svc.unit,
                    svc.main_pid,
                    svc.exec_line
                );
                Some(SimulatedResponse { stdout: out, exit_code: 0, category: "service_enum" })
            } else {
                Some(SimulatedResponse {
                    stdout: format!("Unit {}.service could not be found.\n", unit.strip_suffix(".service").unwrap_or(unit)),
                    exit_code: 4,
                    category: "service_enum",
                })
            }
        }
        ["is-active", unit] => {
            if persona.find_service(unit).is_some() {
                Some(SimulatedResponse { stdout: "active\n".into(), exit_code: 0, category: "service_enum" })
            } else {
                Some(SimulatedResponse { stdout: "inactive\n".into(), exit_code: 3, category: "service_enum" })
            }
        }
        _ => None,
    }
}

fn simulate_service(args: &[&str], persona: &ServerPersona) -> Option<SimulatedResponse> {
    match args {
        ["--status-all"] => {
            let mut out = String::new();
            for s in &persona.services {
                out.push_str(&format!(" [ + ]  {}\n", s.unit));
            }
            Some(SimulatedResponse { stdout: out, exit_code: 0, category: "service_enum" })
        }
        [unit, "status"] => simulate_systemctl(&["status", unit], persona),
        _ => None,
    }
}

fn simulate_df(args: &[&str], persona: &ServerPersona) -> Option<SimulatedResponse> {
    let valid = args.is_empty() || matches!(args, ["-h"] | ["-Th"] | ["-hT"] | ["-k"] | ["-P"]);
    if !valid {
        return None;
    }
    let human = args.iter().any(|a| a.contains('h'));
    let show_type = args.iter().any(|a| a.contains('T'));

    let mut out = String::new();
    if human && show_type {
        out.push_str("Filesystem     Type      Size  Used Avail Use% Mounted on\n");
        for m in &persona.mounts {
            out.push_str(&format!(
                "{:<14} {:<8} {:>5} {:>5} {:>5} {:>4} {}\n",
                m.device, m.fs_type, m.size_h, m.used_h, m.avail_h, m.use_pct, m.mount_point
            ));
        }
    } else if human {
        out.push_str("Filesystem      Size  Used Avail Use% Mounted on\n");
        for m in &persona.mounts {
            out.push_str(&format!(
                "{:<14} {:>5} {:>5} {:>5} {:>4} {}\n",
                m.device, m.size_h, m.used_h, m.avail_h, m.use_pct, m.mount_point
            ));
        }
    } else {
        out.push_str("Filesystem     1K-blocks     Used Available Use% Mounted on\n");
        for m in &persona.mounts {
            out.push_str(&format!(
                "{:<14} {:>9} {:>8} {:>9} {:>4} {}\n",
                m.device, m.blocks_1k, m.used_1k, m.avail_1k, m.use_pct, m.mount_point
            ));
        }
    }
    Some(SimulatedResponse { stdout: out, exit_code: 0, category: "storage_enum" })
}

fn simulate_mount(args: &[&str], persona: &ServerPersona) -> Option<SimulatedResponse> {
    if !args.is_empty() {
        return None;
    }
    let mut out = String::from(
        "sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)\nproc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\ndevpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620)\n",
    );
    for m in &persona.mounts {
        out.push_str(&format!("{} on {} type {} ({})\n", m.device, m.mount_point, m.fs_type, m.opts));
    }
    Some(SimulatedResponse { stdout: out, exit_code: 0, category: "storage_enum" })
}

fn simulate_uptime(args: &[&str], persona: &ServerPersona) -> Option<SimulatedResponse> {
    if !args.is_empty() {
        return None;
    }
    let out = format!(
        " {} up {} days,  6:18,  1 user,  load average: 0.14, 0.19, 0.16\n",
        persona.sample_clock, persona.uptime_days
    );
    Some(SimulatedResponse { stdout: out, exit_code: 0, category: "session_enum" })
}

fn simulate_who(
    args: &[&str],
    persona: &ServerPersona,
    session: &SessionView<'_>,
) -> Option<SimulatedResponse> {
    if !args.is_empty() {
        return None;
    }
    let ip = session.src_ip.unwrap_or("198.51.100.14");
    let out = format!(
        "{:<8} {:<12} 2026-12-04 {} ({})\n",
        session.user,
        session.tty,
        &persona.sample_clock[..5],
        ip
    );
    Some(SimulatedResponse { stdout: out, exit_code: 0, category: "session_enum" })
}

fn simulate_w(
    args: &[&str],
    persona: &ServerPersona,
    session: &SessionView<'_>,
) -> Option<SimulatedResponse> {
    if !args.is_empty() {
        return None;
    }
    let ip = session.src_ip.unwrap_or("198.51.100.14");
    let mut out = format!(
        " {} up {} days,  6:18,  1 user,  load average: 0.14, 0.19, 0.16\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n",
        persona.sample_clock, persona.uptime_days
    );
    out.push_str(&format!(
        "{:<8} {:<8} {:<16} {}    0.00s  0.04s  0.00s w\n",
        session.user,
        session.tty,
        ip,
        &persona.sample_clock[..5]
    ));
    Some(SimulatedResponse { stdout: out, exit_code: 0, category: "session_enum" })
}

fn simulate_last(
    args: &[&str],
    _persona: &ServerPersona,
    session: &SessionView<'_>,
) -> Option<SimulatedResponse> {
    let limit = match args {
        [] => 4usize,
        ["-n", n] => n.parse::<usize>().ok()?.min(10),
        _ => return None,
    };
    let current_ip = session.src_ip.unwrap_or("198.51.100.14");
    let rows = [
        format!("{:<8} {:<12} {:<16} Fri Dec  4 08:19   still logged in\n", session.user, session.tty, current_ip),
        "deploy   pts/0        198.51.100.14    Thu Dec  3 21:14 - 21:29  (00:15)\n".to_owned(),
        "deploy   pts/0        198.51.100.14    Tue Dec  1 14:01 - 14:18  (00:17)\n".to_owned(),
        "reboot   system boot  5.15.0-113-gene  Tue Oct 21 02:01   still running\n".to_owned(),
    ];
    let mut out = String::new();
    for row in rows.into_iter().take(limit) {
        out.push_str(&row);
    }
    out.push_str("\nwtmp begins Tue Oct 21 02:01:24 2026\n");
    Some(SimulatedResponse { stdout: out, exit_code: 0, category: "session_enum" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session() -> SessionView<'static> {
        SessionView {
            user: "deploy",
            host: "web-prod-01",
            src_ip: Some("203.0.113.42"),
            src_port: Some(54321),
            tty: "pts/0",
        }
    }

    #[test]
    fn persona_simulation_matches_web_server_and_is_deterministic() {
        let persona = ServerPersona::default_web_server();
        let sess = sample_session();

        let ps1 = try_simulate_command("ps aux", &persona, &sess).unwrap();
        let ps2 = try_simulate_command("  ps   aux  ", &persona, &sess).unwrap();
        assert_eq!(ps1, ps2);
        assert_eq!(ps1.exit_code, 0);
        assert_eq!(ps1.category, "process_enum");
        assert!(ps1.stdout.contains("nginx: worker process"));
        assert!(ps1.stdout.contains("gunicorn"));
        assert!(ps1.stdout.contains("postgres"));
        assert!(ps1.stdout.contains("sshd: deploy@pts/0"));

        let ss = try_simulate_command("ss -tlnp", &persona, &sess).unwrap();
        assert!(ss.stdout.contains("0.0.0.0:80"));
        assert!(ss.stdout.contains("127.0.0.1:8000"));
        assert!(ss.stdout.contains("127.0.0.1:5432"));

        let ns = try_simulate_command("netstat -an", &persona, &sess).unwrap();
        assert!(ns.stdout.contains("203.0.113.42:54321"));
        assert!(ns.stdout.contains("ESTABLISHED"));

        let st_nginx = try_simulate_command("systemctl status northstar-api", &persona, &sess).unwrap();
        assert_eq!(st_nginx.exit_code, 0);
        assert!(st_nginx.stdout.contains("Active: active (running)"));

        let st_unknown = try_simulate_command("systemctl status unknown-svc", &persona, &sess).unwrap();
        assert_eq!(st_unknown.exit_code, 4);

        let df = try_simulate_command("df -h", &persona, &sess).unwrap();
        assert!(df.stdout.contains("/dev/vda1"));
        assert!(!df.stdout.contains("overlay"));
    }

    #[test]
    fn persona_never_intercepts_compound_mutating_or_direct_path_commands() {
        let persona = ServerPersona::default_web_server();
        let sess = sample_session();
        for passthrough in [
            "ps aux | grep nginx",
            "uptime; id",
            "df -h && ls",
            "/bin/ps aux",
            "systemctl restart nginx",
            "systemctl stop ssh",
            "ps -o pid= -p 1",
            "cat /etc/passwd",
        ] {
            assert!(
                try_simulate_command(passthrough, &persona, &sess).is_none(),
                "{passthrough:?} should execute in real bash, not persona simulator"
            );
        }
    }

    #[test]
    fn anti_fingerprinting_checks_reject_honeypot_tells_and_real_credentials() {
        let persona = ServerPersona::default_web_server();
        let sess = sample_session();

        let forbidden_tells = [
            "blackspider",
            "honeypot",
            "decoy",
            "faketrap",
            "auth-logger",
            "fake-shell",
            "/var/log/sysstat",
            "/tmp/bs-sess",
            "honeypot_logs",
            "System has not been booted with systemd",
            "overlay",
            "strace",
        ];
        let forbidden_secret_markers = [
            "BEGIN RSA PRIVATE KEY",
            "BEGIN OPENSSH PRIVATE KEY",
            "BEGIN EC PRIVATE KEY",
            "PRIVATE KEY-----",
            "AKIA",
            "ASIA",
            "ghp_",
            "gho_",
            "github_pat_",
            "xoxb-",
            "xoxp-",
            "AIza",
        ];

        for cmd in [
            "ps",
            "ps aux",
            "ps -ef",
            "ss -tlnp",
            "ss -an",
            "netstat -an",
            "netstat -tulpn",
            "systemctl",
            "systemctl status",
            "systemctl status nginx",
            "systemctl status northstar-api",
            "service --status-all",
            "df -h",
            "mount",
            "uptime",
            "w",
            "who",
            "last",
        ] {
            let resp = try_simulate_command(cmd, &persona, &sess)
                .unwrap_or_else(|| panic!("expected simulated response for {cmd}"));
            let lower = resp.stdout.to_lowercase();
            for tell in forbidden_tells {
                assert!(
                    !lower.contains(&tell.to_lowercase()),
                    "simulated output for `{cmd}` leaked indicator `{tell}`:\n{}",
                    resp.stdout
                );
            }
        }

        for (name, content) in bundled_fixtures() {
            let lower = content.to_lowercase();
            for tell in forbidden_tells {
                assert!(
                    !lower.contains(&tell.to_lowercase()),
                    "fixture {name} contains honeypot indicator `{tell}`"
                );
            }
            for marker in forbidden_secret_markers {
                assert!(
                    !content.contains(marker),
                    "fixture {name} contains prohibited secret/key prefix `{marker}`"
                );
            }
            for real_ip_or_domain in ["1.1.1.1", "8.8.8.8", "169.254.169.254", "172.30.99.", ".com", ".net", ".org"] {
                assert!(
                    !lower.contains(real_ip_or_domain),
                    "fixture {name} must use only RFC 2606/5737/127.0.0.1 addresses, found `{real_ip_or_domain}`"
                );
            }
        }
    }
}
