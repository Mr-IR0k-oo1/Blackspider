# SSH honeypot. Build context is the repo root (see docker-compose.yml).

# Static musl binary: runs on the Ubuntu base regardless of its glibc version,
# and pulls in none of the agent's ML dependencies.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --no-default-features --bin fake-shell --bin auth-logger

FROM ubuntu:22.04

RUN apt update && apt install -y \
    openssh-server \
    strace \
    sudo \
    iputils-ping \
    net-tools \
    curl \
    wget \
    nmap \
    netcat-traditional \
    dnsutils \
    vim \
    nano \
    less \
    procps \
    lsof \
    tcpdump \
    iproute2 \
    build-essential \
    python3 \
    git \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir /var/run/sshd

# Host keys are generated on first start into a volume, not baked into the
# image. Mount the same volume in every decoy: they then look like one server,
# and a fresh container triggers no host key warning.
# Forwarded connections do not pass through fake-shell, so they would not be
# logged.
RUN rm -f /etc/ssh/ssh_host_* && \
    mkdir -p /var/lib/ssh-hostkeys && \
    printf '%s\n' \
        'HostKey /var/lib/ssh-hostkeys/ssh_host_ed25519_key' \
        'HostKey /var/lib/ssh-hostkeys/ssh_host_ecdsa_key' \
        'HostKey /var/lib/ssh-hostkeys/ssh_host_rsa_key' \
        'AddressFamily inet' \
        'AllowUsers deploy' \
        'PermitRootLogin no' \
        'PubkeyAuthentication no' \
        'AllowTcpForwarding no' \
        'AllowStreamLocalForwarding no' \
        'AllowAgentForwarding no' \
        'X11Forwarding no' \
        'PermitTunnel no' \
        'GatewayPorts no' \
        'MaxAuthTries 4' \
        'MaxStartups 10:30:30' \
        'UsePAM yes' \
        'SyslogFacility AUTH' \
        'LogLevel VERBOSE' \
        > /etc/ssh/sshd_config.d/10-server.conf

# Logs are write-only for the intruder: they can append, but not read, list or
# delete them. auth.jsonl is 0640 root:telemetry (written only by root-owned
# auth-logger). Group 10001 is the agent's group, which reads them.
# The path must match DEFAULT_LOG_DIR in src/config.rs.
RUN groupadd --gid 10001 telemetry && \
    mkdir -p /var/log/sysstat && \
    touch /var/log/sysstat/events.jsonl /var/log/sysstat/syscalls.jsonl /var/log/sysstat/auth.jsonl /var/log/sysstat/.storage_status.json && \
    chown root:telemetry /var/log/sysstat /var/log/sysstat/events.jsonl /var/log/sysstat/syscalls.jsonl /var/log/sysstat/auth.jsonl /var/log/sysstat/.storage_status.json && \
    chmod 0662 /var/log/sysstat/events.jsonl /var/log/sysstat/syscalls.jsonl && \
    chmod 0640 /var/log/sysstat/auth.jsonl /var/log/sysstat/.storage_status.json && \
    chmod 0711 /var/log/sysstat

# The decoy's login. There is no default: every build must choose a password.
# A build secret, so it stays out of the image history. Changing a secret does
# not invalidate the build cache: rebuild with --no-cache to change the password.
# Explicit UID/GID 1000 matches the tmpfs mount ownership on /home/deploy.
RUN --mount=type=secret,id=DECOY_SSH_PASSWORD,env=DECOY_SSH_PASSWORD \
    test -n "$DECOY_SSH_PASSWORD" || { echo 'Set the DECOY_SSH_PASSWORD build secret' >&2; exit 1; }; \
    groupadd --gid 1000 deploy && \
    useradd --uid 1000 --gid 1000 -m -s /usr/local/bin/bash deploy && \
    printf 'deploy:%s\n' "$DECOY_SSH_PASSWORD" | chpasswd

# Installed as `bash`, so the login shell in /etc/passwd looks normal. Root-owned
# so the intruder cannot replace it. As root in the container, use /bin/bash:
# plain `bash` is this program.
COPY --from=build --chmod=755 /src/target/release/fake-shell /usr/local/bin/bash
COPY --from=build --chmod=750 /src/target/release/auth-logger /usr/local/bin/auth-logger

EXPOSE 22

# auth-logger binds /dev/log (0660 root:root) and parses sshd's syslog auth
# stream into /var/log/sysstat/auth.jsonl (0640 root:telemetry) while echoing
# lines to stderr for `docker logs`.
# /run/sshd is created at startup so /run can be mounted as an empty tmpfs under
# read_only: true. /home/deploy skeleton files are seeded on empty tmpfs.
# flock: decoys that start together and share the key volume must not race.
CMD ["/bin/sh", "-c", "mkdir -p /run/sshd && chmod 0755 /run/sshd && ([ -e /home/deploy/.bashrc ] || (cp -an /etc/skel/. /home/deploy/ && chown -R deploy:deploy /home/deploy)) && touch /var/log/sysstat/events.jsonl /var/log/sysstat/syscalls.jsonl /var/log/sysstat/auth.jsonl /var/log/sysstat/.storage_status.json && chown root:telemetry /var/log/sysstat /var/log/sysstat/events.jsonl /var/log/sysstat/syscalls.jsonl /var/log/sysstat/auth.jsonl /var/log/sysstat/.storage_status.json && chmod 0711 /var/log/sysstat && chmod 0662 /var/log/sysstat/events.jsonl /var/log/sysstat/syscalls.jsonl && chmod 0640 /var/log/sysstat/auth.jsonl /var/log/sysstat/.storage_status.json && rm -f /dev/log && /usr/local/bin/auth-logger /var/log/sysstat/auth.jsonl & i=0; while [ ! -S /dev/log ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done; [ -S /dev/log ] || exit 1; flock /var/lib/ssh-hostkeys /bin/sh -c 'for t in ed25519 ecdsa rsa; do k=/var/lib/ssh-hostkeys/ssh_host_${t}_key; [ -f \"$k\" ] || ssh-keygen -q -t \"$t\" -N \"\" -f \"$k\" || exit 1; done' && exec /usr/sbin/sshd -D"]
