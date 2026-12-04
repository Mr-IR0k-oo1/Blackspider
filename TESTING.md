# BlackSpider verification runbook (Linux)

Run these checks before treating a build as ready. Do **not** expose the
honeypot outside an isolated research VM until the Linux smoke suite passes.

## Prerequisites

- **Rust**: stable `cargo` and `clippy` (either via `rustup` or system packages)
- **Docker**: Docker Engine and Compose v2 (`docker compose`)
- **Frontend**: `bun`
- **Smoke test (VM/host only)**: `iptables`, `ip6tables`, `ss`, `ssh`, `curl`, `python3`, and root/`sudo`

## 1. Clean only temporary verification targets (optional)

Use this only if previous isolated Cargo verification builds filled the disk.
It deliberately does **not** delete the repository's normal `target/` folder.

```bash
rm -rf target-verify target-verify-stable
```

## 2. Rust verification

Use the active stable Rust toolchain (`cargo` directly, or prefix with
`rustup run stable` if managing multiple toolchains). The full command verifies
the agent, including optional ML dependencies. If private model assets are
unavailable, the regular tests still run; the explicitly ignored model-asset
check does not.

```bash
cargo test --locked
cargo test --locked --no-default-features
cargo clippy --locked --all-targets -- -D warnings
```

If private ML assets are present under `assets/`, you can also run:

```bash
cargo test --locked --test eval_suite -- --ignored
```

## 3. Compose & script configuration checks

The default profile must bind SSH only to loopback. The research profile is for
an isolated VM only and must not be combined with the default Compose file.

```bash
docker compose -f docker-compose.yml config --quiet
docker compose -f docker-compose.research.yml config --quiet
bash -n deploy/egress-firewall.sh scripts/eval-docker-smoke.sh
```

Expected default listener after starting the normal stack:

```text
127.0.0.1:2222 -> container port 22
```

## 4. Frontend test & build

Install locked dependencies if `frontend/node_modules` is missing, then run tests and build
inside a subshell so your working directory stays at the repository root:

```bash
(cd frontend && ([ -d node_modules ] || bun install --frozen-lockfile) && bun test && bun run build)
```

## 5. Quick offline pre-flight (sections 2–4)

Run all non-privileged checks before running the isolated-VM smoke suite:

```bash
cargo test --locked && \
cargo test --locked --no-default-features && \
cargo clippy --locked --all-targets -- -D warnings && \
docker compose -f docker-compose.yml config --quiet && \
docker compose -f docker-compose.research.yml config --quiet && \
bash -n deploy/egress-firewall.sh scripts/eval-docker-smoke.sh && \
(cd frontend && ([ -d node_modules ] || bun install --frozen-lockfile) && bun test && bun run build)
```

## 6. Required Linux isolated-VM smoke test

Run this only on a dedicated Linux VM with Docker Engine, Compose v2,
`iptables`, `ip6tables`, `ss`, `ssh`, `curl`, Python 3, and root or `sudo` access.
The script creates a temporary password if no `.env` exists, verifies loopback
binding, applies default-deny egress controls, checks telemetry, verifies
integrity, and tears down the test stack unless `--keep` is supplied.

```bash
sudo -v && ./scripts/eval-docker-smoke.sh
```

Useful alternatives:

```bash
# Validate container and firewall setup without interactive SSH telemetry.
sudo -v && ./scripts/eval-docker-smoke.sh --no-ssh-smoke

# Keep the stack only when investigating a failed smoke check.
sudo -v && ./scripts/eval-docker-smoke.sh --keep
```

## Completion criteria

- All Rust tests and Clippy pass.
- Both Compose configurations and shell scripts validate.
- The frontend build passes.
- The Linux smoke script passes without weakening egress controls.
- The default service is never exposed beyond `127.0.0.1`.

