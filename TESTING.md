# BlackSpider verification runbook

Run these checks before treating a build as ready. Do **not** expose the
honeypot outside an isolated research VM until the Linux smoke suite passes.

## 1. Clean only temporary verification targets (Windows)

Use this only if previous isolated Cargo verification builds filled the disk.
It deliberately does **not** delete the repository's normal `target/` folder.

```powershell
Remove-Item -LiteralPath "C:\Users\Kishanth\Music\Blackspider\target-verify" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath "C:\Users\Kishanth\Music\Blackspider\target-verify-stable" -Recurse -Force -ErrorAction SilentlyContinue
```

## 2. Rust verification (Windows or Linux)

Use the active stable Rust toolchain. The full command verifies the agent,
including optional ML dependencies. If private model assets are unavailable,
the regular tests still run; the explicitly ignored model-asset check does not.

```powershell
rustup run stable cargo test --locked
rustup run stable cargo test --locked --no-default-features
rustup run stable cargo clippy --locked --all-targets -- -D warnings
```

## 3. Compose configuration checks

The default profile must bind SSH only to loopback. The research profile is for
an isolated VM only and must not be combined with the default Compose file.

```powershell
docker compose -f docker-compose.yml config --quiet
docker compose -f docker-compose.research.yml config --quiet
```

Expected default listener after starting the normal stack:

```text
127.0.0.1:2222 -> container port 22
```

## 4. Frontend build

```powershell
Set-Location frontend
bun run build
Set-Location ..
```

## 5. Required Linux isolated-VM smoke test

Run this only on a dedicated Linux VM with Docker Engine, Compose v2,
`iptables`, `ip6tables`, `ss`, `ssh`, `curl`, Python 3, and root or sudo access.
The script creates a temporary password if no `.env` exists, verifies loopback
binding, applies default-deny egress controls, checks telemetry, verifies
integrity, and tears down the test stack unless `--keep` is supplied.

```bash
./scripts/eval-docker-smoke.sh
```

Useful alternatives:

```bash
# Validate container and firewall setup without interactive SSH telemetry.
./scripts/eval-docker-smoke.sh --no-ssh-smoke

# Keep the stack only when investigating a failed smoke check.
./scripts/eval-docker-smoke.sh --keep
```

## Completion criteria

- All Rust tests and Clippy pass.
- Both Compose configurations validate.
- The frontend build passes.
- The Linux smoke script passes without weakening egress controls.
- The default service is never exposed beyond `127.0.0.1`.

