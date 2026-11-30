# SSH honeypot. Build context is the repo root (see docker-compose.yml).

# Static musl binary: runs on the Ubuntu base regardless of its glibc version,
# and pulls in none of the agent's ML dependencies.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --no-default-features --bin fake-shell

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

# Create attacker user
RUN useradd -m attacker && echo "attacker:password123" | chpasswd

# Logs are write-only for the attacker: they can append, but not read, list or
# delete them. Group 10001 is the agent's group, which reads them.
RUN groupadd --gid 10001 telemetry && \
    mkdir -p /honeypot/logs && \
    touch /honeypot/logs/events.jsonl /honeypot/logs/syscalls.log && \
    chown root:telemetry /honeypot/logs/events.jsonl /honeypot/logs/syscalls.log && \
    chmod 0662 /honeypot/logs/events.jsonl /honeypot/logs/syscalls.log && \
    chmod 0711 /honeypot/logs

# Root-owned so the attacker cannot replace their own login shell.
COPY --from=build /src/target/release/fake-shell /usr/local/bin/fake-shell
RUN chmod 755 /usr/local/bin/fake-shell && usermod -s /usr/local/bin/fake-shell attacker

# Host keys are generated on first start into a volume, not baked into the
# image: every deployment gets its own keys and keeps them across rebuilds.
RUN rm -f /etc/ssh/ssh_host_* && \
    mkdir -p /var/lib/ssh-hostkeys && \
    printf '%s\n' \
        'HostKey /var/lib/ssh-hostkeys/ssh_host_ed25519_key' \
        'HostKey /var/lib/ssh-hostkeys/ssh_host_ecdsa_key' \
        'HostKey /var/lib/ssh-hostkeys/ssh_host_rsa_key' \
        'LogLevel VERBOSE' \
        > /etc/ssh/sshd_config.d/10-honeypot.conf

EXPOSE 22

# -e: sshd's auth log (logins, failed passwords, source IPs) goes to `docker logs`.
CMD ["/bin/sh", "-c", "for t in ed25519 ecdsa rsa; do k=/var/lib/ssh-hostkeys/ssh_host_${t}_key; [ -f \"$k\" ] || ssh-keygen -q -t \"$t\" -N '' -f \"$k\"; done; exec /usr/sbin/sshd -D -e"]
