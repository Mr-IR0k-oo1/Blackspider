# BlackSpder


---

# Modular SSH Honeypot with Telemetry Extraction Pipeline

## Overview

This project implements a modular SSH honeypot architecture using Docker containers with a separated telemetry extraction agent.

The system captures:

* Executed shell commands
* Full system call traces (`strace`)
* Encoded payload decoding (base64 / hex)
* Clean command-only dataset
* Clean syscall-only dataset

The honeypot and telemetry processor run in separate containers to ensure architectural isolation and clean data flow.

This project is intended for cybersecurity research, adversary behavior analysis, and dataset generation.

---

# Architecture

```
                ┌─────────────────────────┐
                │  SSH Honeypot Container │
                │  - OpenSSH              │
                │  - Fake Shell           │
                │  - strace capture       │
                └─────────────┬───────────┘
                              │ writes
                              ▼
                ┌─────────────────────────┐
                │  Docker Volume          │
                │  honeypot_logs          │
                └─────────────┬───────────┘
                              │ read-only
                              ▼
                ┌─────────────────────────┐
                │  Communication Agent    │
                │  - Extract commands     │
                │  - Decode payloads      │
                │  - Extract syscalls     │
                │  - Write clean datasets │
                └─────────────┬───────────┘
                              ▼
                Clean command + syscall logs
```

---

# Repository Structure

```
project-root/
│
├── honeypot/
│   ├── Dockerfile
│   └── fake_shell.sh
│
├── comm_agent/
│   ├── Dockerfile
│   └── agent.py
│
├── docker-compose.yml
├── agent_output/        (auto-created or manual)
└── README.md
```

---

# Prerequisites

* Docker 20+
* Docker Compose v2+
* Linux host (recommended)
* Basic understanding of Docker networking

Verify installation:

```bash
docker --version
docker compose version
```

---

# Full Environment Setup

## 1️⃣ Clone Repository

```bash
git clone https://github.com/<your-username>/<repo-name>.git
cd <repo-name>
```

---

## 2️⃣ Create Output Directory

This is where clean logs will be stored on host.

```bash
mkdir agent_output
```

---

## 3️⃣ Build and Start Environment

```bash
docker compose up --build -d
```

This will:

* Build honeypot container
* Build comm-agent container
* Create isolated network
* Create shared volume
* Start services

---

## 4️⃣ Verify Containers

```bash
docker ps
```

You should see:

* honeypot
* comm-agent

---

# Using the Honeypot

Connect via SSH:

```bash
ssh attacker@localhost -p 2222
```

Password:

```
password123
```

Run commands:

```
ls
whoami
echo dW5hbWU=
```

---

# Generated Output

Clean logs will appear in:

```
agent_output/clean_commands.log
agent_output/clean_syscalls.log
```

### clean_commands.log

Contains only executed commands:

```
ls
whoami
uname
```

No timestamps
No IP metadata
No noise

---

### clean_syscalls.log

Contains raw system calls:

```
execve("/usr/bin/ls", ["ls"], 0x7ffd...)
openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3
read(3, ...
```

---

# How It Works

## Honeypot Container

* Runs OpenSSH server
* Uses custom shell wrapper
* Logs commands to shared volume
* Executes commands under `strace`
* Logs syscall traces

## Communication Agent

* Monitors shared volume
* Extracts command portion only
* Decodes base64 and hex payloads
* Writes clean datasets
* Separates command data from metadata

---

# Stopping the Environment

Stop containers but keep data:

```bash
docker compose stop
```

Stop and remove containers:

```bash
docker compose down
```

Full cleanup including volumes (deletes raw logs):

```bash
docker compose down -v
```

---

# Rebuilding From Scratch

```bash
docker compose down -v
docker compose up --build -d
```

---

# Troubleshooting

## Container Name Conflict

If you see:

```
container name already in use
```

Run:

```bash
docker rm -f honeypot comm-agent
```

Then:

```bash
docker compose up -d --build
```

---

## SSH Host Key Warning

If SSH says:

```
REMOTE HOST IDENTIFICATION HAS CHANGED
```

Run:

```bash
ssh-keygen -R "[localhost]:2222"
```

Then reconnect.

---

## Agent Container Not Running

Check logs:

```bash
docker logs comm-agent
```

If needed:

```bash
docker compose restart
```

---

# Security Considerations

⚠ This project is for research and defensive experimentation only.

If exposed publicly:

* Do not deploy on personal network
* Use isolated VM
* Restrict outbound traffic
* Monitor disk usage
* Consider command simulation instead of execution

---

# Known Limitations

* Syscall logs grow rapidly
* No session grouping yet
* No rate limiting
* No outbound traffic control
* No persistence of SSH host keys by default

---

# Future Enhancements

* Session correlation
* JSON structured telemetry
* MITRE ATT&CK mapping
* Command risk scoring
* eBPF-based syscall capture
* Real-time anomaly detection
* Kafka or SIEM integration
* Behavioral clustering
* Per-IP dataset separation
* TTY replay logging

---

# Disclaimer

This project is intended for cybersecurity research, education, and defensive experimentation only.
The author assumes no responsibility for misuse.

---

# License
