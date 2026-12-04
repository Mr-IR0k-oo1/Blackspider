# BlackSpider benchmark results — `run-20261205-r2`

Commit `81085af` · captured 2026-12-04T19:48:03Z · all values from `raw/` in this directory.

**Legend:** **(M)** measured, read directly from a raw file · **(C)** calculated from measured values (formula given) · **n/a** unavailable (reason given). `a ± b` = mean ± 95 % CI half-width (Student t) across repetitions.

## 1. Executive summary

- **Scope:** offline benchmark of the `blackspider cleaner` pipeline (raw honeypot JSONL → parse → correlate → detect → sealed `agent_output/`) with synthetic TEST-NET workloads. No SSH, no fake-shell execution, no Docker, no firewall changes, no sudo, no network.
- **Tests:** 242 passed, 0 failed across default, no-default-features, and the opt-in ML-asset suite.
- **Drain throughput, large backlogs (C):** 3,932 ± 368 cmd/s for a 5,000-command backlog; 2,921 ± 626 cmd/s for 50,000 (6.4 ± 1.4 MB/s of raw input). Single-threaded; peak RSS 52.6 ± 1.2 MB.
- **Paced saturation (C):** offered 5,000 cmd/s → achieved 4,450 ± 123 cmd/s with p99 1,479 ± 132 ms. At 10,000 offered it achieved 5,237 ± 337 cmd/s and p50 latency rose to 4,900 ± 314 ms (queueing). No loss at any rate.
- **Latency at 100 concurrent sessions, ~200 cmd/s (C):** p50 507 ± 29 ms, p95 905 ± 52 ms, p99 981 ± 79 ms, at 3.8 ± 0.2 % of one core and 9.6 ± 0.7 MB RSS. The floor is the 500 ms `CLEANER_POLL` (harness floor ≈ 0.55 ms).
- **10-minute sustained run (M):** 60,683 commands, 0 lost, 0 duplicated, no crash, integrity OK; p50/p95/p99 517/1,011/4,752 ms; RSS grew 6.8 → 19.7 MB (second-half slope 334 KB/min (C)).
- **Detection (M):** `eval-detections` on its 10 labelled scenarios: 11 TP, 0 FP, 0 FN, 3 TN (precision 1.0, recall 1.0). Live synthetic trials: 60/60 expected detections, 0/30 benign trials alerted; detection latency p50 610 ms, p95 753 ms (C).
- **Detection gap (M):** a failed-login flood rotating over 4,000 IPs (> the 2,048-IP tracking cap) produced **0** brute-force detections although every IP reached ≥ 5 failures. With 1,000 IPs, all 1,000 were detected.
- **Reliability (M):** no record was lost in any case (malformed, missing-field, duplicate, oversized, partial-line or SIGKILL-restart input) and no run crashed. However: duplicated raw lines are emitted twice (no dedup); SIGKILL restarts re-emit up to 12,959 duplicate telemetry records in a single run (at-least-once); records with `schema_version: 2` or without `command_id` are accepted; and `verify-integrity` exits 1 on an output directory produced from empty input.

## 2. Environment

| Item | Value (M) |
|---|---|
| CPU | 13th Gen Intel(R) Core(TM) i5-13420H, 12 logical CPUs, governor `powersave` |
| Memory | 16064616 kB total, 12390500 kB available at start |
| OS / kernel | Arch Linux / 7.2.11-arch1-1 (x86_64) |
| Rust | rustc 1.99.1 (58cf8f9c3 2026-10-13) (Arch Linux rust 1:1.99.1-1) |
| Python (harness) | 3.14.8 |
| Commit | 81085af61f333ff823caec5ed358caa16834340f |
| Load avg at start | 1.89, 1.22, 0.52 |
| Build | `cargo build --release --locked --offline --bins` (release profile) |

The machine was a laptop running the `powersave` governor with other user processes present. CPU frequency was not pinned, so expect run-to-run variance; the CIs below show it.

## 3. Configuration and method

- Harness: the existing `benchmarks/runners/pipeline.py` (untracked `benchmarks/` directory), `benchmarks/config/default.json` deep-merged with `config/run.json` (adds backlog sizes 100/500/1,000/5,000).
- Repetitions: 3 per level. Warm-up: 1 discarded backlog run (2,000 commands) before the pipeline experiments, the built-in warm-up run in `scaling`, 1 discarded `eval-detections` run, and 1 discarded reliability case.
- Every run starts a fresh `blackspider cleaner` (release binary, production defaults) on fresh scratch dirs. A 1 ms-poll watcher timestamps when each record appears in `agent_output/`.
- Latency = time from the raw line's append to the record becoming visible in the output file. It therefore includes up to one 500 ms `CLEANER_POLL` sleep.
- CPU % is per-core (100 % = one core), sampled from `/proc` every 0.25 s. RSS comes from `/proc/<pid>/status`.
- The exact commands are in `commands.log`. Per-step exit codes are in `logs/run_all.log`.

## 4. Performance

### 4.1 Measurement floor (M)

| Rep | p50 ms | p95 ms | p99 ms | max ms |
|---|---|---|---|---|
| 0 | 0.554 | 1.052 | 1.113 | 1.292 |
| 1 | 0.542 | 1.050 | 1.103 | 11.873 |
| 2 | 0.548 | 1.043 | 1.120 | 12.744 |

Harness-only write→watch latency, with no BlackSpider involved. It is negligible next to the latencies below.

### 4.2 Backlog drain = maximum throughput (workload sizes 100 → 50,000)

A pre-written backlog is drained from a cold start. Throughput (C) = commands ÷ (time from the ready banner to the last `command_telemetry` record). Latency is measured from the preload, so it is a *time-to-output* figure.

| Nominal cmds | Actual cmds (M) | Drain s (C) | Throughput cmd/s (C) | Raw MB/s (C) | Time-to-output p50 / p99 ms (C) | CPU % mean / max (C) | RSS max MB (C) | Lost / dup (M) |
|---|---|---|---|---|---|---|---|---|
| 100 | 93, 95, 97 | 0.07 ± 0.04 | 1,475 ± 1,021 | 4.4 ± 3.0 | 79 ± 34 / 79 ± 34 | 2.5 ± 2.7 / 5.1 ± 5.5 | 8.5 ± 0.7 | 0 / 0 |
| 500 | 496, 492, 494 | 0.11 ± 0.03 | 4,619 ± 1,118 | 10.7 ± 2.6 | 100 ± 28 / 101 ± 28 | 9.1 ± 6.5 / 16.5 ± 5.8 | 12.2 ± 1.3 | 0 / 0 |
| 1,000 | 996, 987, 997 | 0.35 ± 1.00 | 6,137 ± 10,677 | 13.8 ± 24.0 | 309 ± 878 / 311 ± 878 | 9.9 ± 7.6 / 21.9 ± 5.5 | 15.9 ± 1.2 | 0 / 0 |
| 5,000 | 4995, 5004, 4993 | 1.27 ± 0.12 | 3,932 ± 368 | 8.6 ± 0.8 | 1,253 ± 135 / 1,262 ± 135 | 10.8 ± 0.8 / 32.2 ± 11.9 | 39.7 ± 4.6 | 0 / 0 |
| 10,000 | 10001, 9993, 9982 | 3.30 ± 0.03 | 3,032 ± 19 | 6.6 ± 0.0 | 1,267 ± 188 / 3,107 ± 55 | 9.3 ± 1.4 / 32.4 ± 6.5 | 42.5 ± 6.5 | 0 / 0 |
| 50,000 | 49996, 50017, 49998 | 17.21 ± 3.70 | 2,921 ± 626 | 6.4 ± 1.4 | 7,319 ± 1,890 / 17,151 ± 3,348 | 11.1 ± 2.9 / 35.5 ± 11.8 | 52.6 ± 1.2 | 0 / 0 |

The small backlogs (≤ 1,000) finish in one or two polls, so their throughput is bounded by timing granularity and is not a capacity figure. One 1,000-command run took 0.81 s instead of about 0.11 s, which accounts for the wide CI. Its cleaner start-up was 108 ms instead of about 21 ms; the cause was not determined. The mean CPU % over a drain understates peak demand: the cleaner is single-threaded, and the max column shows the busiest 0.25 s sample.

### 4.3 Concurrent sessions at 2 cmd/s per session (20 s each)

| Sessions | Commands (M) | Offered / achieved cmd/s (C) | Latency mean / p50 / p95 / p99 ms (C) | Auth p50 ms (C) | CPU % mean (C) | RSS max MB (C) | Detections (M) | Lost / dup |
|---|---|---|---|---|---|---|---|---|
| 1 | 40 ± 1 | 2.0 ± 0.1 / 1.8 ± 0.1 | 1,658 ± 220 / 1,523 ± 188 / 2,973 ± 277 / 3,349 ± 1,095 | 1,861 ± 3,820 | 0.5 ± 0.1 | 7.2 ± 0.7 | 2 ± 3 | 0 / 0 |
| 5 | 200 ± 3 | 10.1 ± 0.0 / 9.4 ± 0.7 | 1,318 ± 363 / 1,267 ± 259 / 2,359 ± 1,084 / 2,624 ± 1,314 | 1,452 ± 935 | 0.7 ± 0.3 | 7.1 ± 0.8 | 11 ± 4 | 0 / 0 |
| 10 | 399 ± 5 | 20.0 ± 0.3 / 18.5 ± 3.1 | 1,351 ± 114 / 1,347 ± 146 / 2,277 ± 371 / 2,725 ± 759 | 2,144 ± 1,968 | 0.8 ± 0.2 | 7.5 ± 0.9 | 20 ± 4 | 0 / 0 |
| 25 | 998 ± 9 | 50.0 ± 0.6 / 47.4 ± 5.5 | 1,022 ± 1,063 / 992 ± 1,044 / 1,809 ± 1,564 / 2,099 ± 973 | 1,562 ± 1,196 | 1.4 ± 1.0 | 7.9 ± 1.0 | 58 ± 9 | 0 / 0 |
| 50 | 2,001 ± 1 | 100.1 ± 0.1 / 98.4 ± 1.5 | 463 ± 66 / 460 ± 49 / 853 ± 187 / 1,026 ± 568 | 529 ± 316 | 2.4 ± 0.2 | 8.3 ± 1.2 | 114 ± 13 | 0 / 0 |
| 100 | 3,993 ± 7 | 199.6 ± 0.3 / 196.0 ± 2.1 | 507 ± 28 / 507 ± 29 / 905 ± 52 / 981 ± 79 | 682 ± 147 | 3.8 ± 0.2 | 9.6 ± 0.7 | 232 ± 20 | 0 / 0 |

**Observation (unexplained):** at low load (1–25 sessions, ≤ 50 cmd/s) the median latency is about 1.0–1.5 s. At 50–100 sessions it is about 0.46–0.51 s, close to the expected one-poll floor. One 25-session repetition fell into the fast mode (p50 507 ms vs about 1,230 ms in the other two). The cause was not established; this harness cannot tell a cleaner wait-for-session hold apart from a poll-phase effect.

### 4.4 Offered-rate sweep (50 sessions, 10 s each)

| Offered target cmd/s | Offered (C) | Achieved (C) | p50 ms (C) | p95 ms (C) | p99 ms (C) | CPU % mean / max (C) | RSS max MB (C) | Lost / dup (M) |
|---|---|---|---|---|---|---|---|---|
| 100 | 100 ± 0 | 96 ± 11 | 485 ± 39 | 889 ± 39 | 944 ± 9 | 2.5 ± 0.2 / 7.6 ± 0.0 | 8.2 ± 0.5 | 0 / 0 |
| 500 | 500 ± 1 | 433 ± 87 | 562 ± 104 | 1,279 ± 1,255 | 1,913 ± 1,792 | 5.3 ± 2.0 / 17.7 ± 5.4 | 12.4 ± 2.0 | 0 / 0 |
| 1,000 | 1,000 ± 1 | 928 ± 67 | 929 ± 1,516 | 2,632 ± 6,909 | 2,812 ± 7,374 | 8.6 ± 2.2 / 30.4 ± 16.3 | 28.3 ± 37.0 | 0 / 0 |
| 2,000 | 1,999 ± 1 | 1,911 ± 63 | 712 ± 36 | 1,226 ± 43 | 1,333 ± 136 | 16.2 ± 0.3 / 42.7 ± 4.4 | 35.2 ± 2.0 | 0 / 0 |
| 5,000 | 4,997 ± 2 | 4,450 ± 123 | 808 ± 39 | 1,372 ± 92 | 1,479 ± 132 | 21.9 ± 0.9 / 70.4 ± 22.1 | 51.7 ± 2.6 | 0 / 0 |
| 10,000 | 9,995 ± 5 | 5,237 ± 337 | 4,900 ± 314 | 9,091 ± 1,194 | 9,491 ± 1,200 | 23.2 ± 0.9 / 63.7 ± 37.0 | 53.9 ± 2.0 | 0 / 0 |
| 20,000 | 19,983 ± 22 | 4,040 ± 272 | 15,272 ± 2,451 | 38,474 ± 3,194 | 39,584 ± 3,371 | 18.6 ± 0.7 / 61.6 ± 34.8 | 57.1 ± 1.2 | 0 / 0 |

Achieved (C) = delivered commands ÷ (last output − first write). Throughput saturates between 5,000 and 10,000 offered cmd/s; past that point latency grows with backlog rather than records being dropped. One 1,000 cmd/s repetition had p99 6.2 s (an outlier that widens its CI). The 20,000 cmd/s level achieves *less* (≈ 4,000/s) than the 10,000 level, which suggests contention with the writer process on the same machine.

### 4.5 Sustained 600 s run with session churn and failed-login noise (single run, M)

| Metric | Value |
|---|---|
| Commands | 60,683 |
| Auth events | 3,900 |
| Achieved cmd/s (C) | 101.1 |
| Latency mean ms | 626 |
| Latency p50 ms | 517 |
| Latency p95 ms | 1,011 |
| Latency p99 ms | 4,752 |
| Latency max ms | 9,650 |
| Auth p50 / p99 ms | 581 / 4,963 |
| CPU % mean / max | 2.7 / 15.3 |
| CPU seconds | 16.04 |
| RSS mean / max MB | 16.2 / 19.7 |
| RSS slope first half / second half KB/min (C, least squares) | 1,849 / 334 |
| Bytes written (wchar) MB | 142.7 |
| Detections | 3,496 |
| Lost (clean/tel/auth) / dup | 0/0/0 / 0 |
| Crashed / integrity OK | False / True |

The p99 (4.75 s) is much higher than the p95 (1.0 s), meaning periodic stalls hit about 1–5 % of commands. One candidate is the 5 s idle-maintenance pass (rotation/retention/sealing), but that has not been verified. RSS was still growing in the second half (about 0.33 MB/min). With a single 10-minute run it is not possible to tell bounded warm-up (the detector caps at 2,048 IPs/sessions) from a leak. A longer run is needed.

### 4.6 Pooled latency percentiles (C)

Percentiles over all per-command latencies concatenated across levels and repetitions. Rate-sweep pooling is dominated by the overloaded levels and is shown only for completeness.

| Pool | n | mean ms | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| scaling_all_levels_all_reps | 22,894 | 635 | 557 | 1,692 | 2,210 | 3,953 |
| rate_sweep_all_levels_all_reps | 1,157,912 | 10,292 | 6,622 | 36,661 | 39,702 | 41,015 |
| sustained | 60,683 | 626 | 517 | 1,011 | 4,752 | 9,650 |

### 4.7 Events processed per batch (M, from `integrity_manifest.jsonl` `line_count`)

Taken from a separate batch-probe pass (same harness, scratch kept; its timings are not used elsewhere). Each sealed `raw:*` batch is one cleaner poll's read of that file.

| Workload | Stream | Batches per run (M) | Mean lines/batch (C, mean of runs) | Max lines/batch (M) |
|---|---|---|---|---|
| backlog_100 | raw:events.jsonl | [1, 1, 1] | 390.0 | 394 |
| backlog_100 | raw:syscalls.jsonl | [1, 1, 1] | 95.0 | 97 |
| backlog_100 | raw:auth.jsonl | [1, 1, 1] | 200.0 | 200 |
| backlog_500 | raw:events.jsonl | [1, 1, 1] | 1,188.0 | 1,192 |
| backlog_500 | raw:syscalls.jsonl | [1, 1, 1] | 494.0 | 496 |
| backlog_500 | raw:auth.jsonl | [1, 1, 1] | 200.0 | 200 |
| backlog_1000 | raw:events.jsonl | [1, 1, 1] | 2,186.7 | 2,194 |
| backlog_1000 | raw:syscalls.jsonl | [1, 1, 1] | 993.3 | 997 |
| backlog_1000 | raw:auth.jsonl | [1, 1, 1] | 200.0 | 200 |
| backlog_5000 | raw:events.jsonl | [1, 1, 1] | 10,194.7 | 10,208 |
| backlog_5000 | raw:syscalls.jsonl | [1, 1, 1] | 2,700.0 | 2,700 |
| backlog_5000 | raw:auth.jsonl | [1, 1, 1] | 200.0 | 200 |
| paced_rate_100 | raw:events.jsonl | [8, 8, 8] | 137.8 | 163 |
| paced_rate_100 | raw:syscalls.jsonl | [8, 9, 9] | 58.0 | 74 |
| paced_rate_100 | raw:auth.jsonl | [2, 2, 2] | 50.0 | 50 |
| paced_rate_1000 | raw:events.jsonl | [7, 6, 6] | 1,603.8 | 2,890 |
| paced_rate_1000 | raw:syscalls.jsonl | [7, 7, 7] | 714.5 | 1,291 |
| paced_rate_1000 | raw:auth.jsonl | [2, 2, 2] | 50.0 | 50 |
| paced_rate_5000 | raw:events.jsonl | [6, 7, 5] | 8,508.0 | 13,071 |
| paced_rate_5000 | raw:syscalls.jsonl | [7, 7, 6] | 2,305.1 | 2,701 |
| paced_rate_5000 | raw:auth.jsonl | [2, 3, 2] | 44.4 | 50 |

Syscall batches cap at 2,700 lines (≈ the 4 MiB `MAX_TAIL_BATCH_BYTES` per-poll read limit for 16-line traces). Event batches are not capped by line count, but their bytes are capped by the same limit.

### 4.8 Syscall-trace volume

`trace_size` (existing harness) timed only *until command telemetry was complete*, so its numbers are a time-to-telemetry figure, not trace throughput. The supplementary `trace_drain` measured until every trace reached `clean_syscalls*.jsonl`:

| Trace lines/cmd | Rep | Commands | Raw syscalls MB (M) | Drain s (M) | Syscall MB/s (C) | cmd/s incl. traces (C) |
|---|---|---|---|---|---|---|
| 16 | 0 | 4,994 | 7.7 | 1.64 | 4.73 | 3,052 |
| 16 | 1 | 4,988 | 7.7 | 1.74 | 4.44 | 2,865 |
| 16 | 2 | 4,993 | 7.7 | 1.89 | 4.10 | 2,647 |
| 160 | follow-up, 1 rep | 4,994 | ≈ 67 | 13.4 (±1 s polling) | ≈ 5.0 (C) | ≈ 373 (C) |
| 1,600 | follow-up, 1 rep | 4,994 | ≈ 662 | not finished in 120 s | n/a | n/a |

The original `trace_drain` results for 160 and 1,600 lines (1,555 / 155 traces 'delivered') are **invalid**: the driver never read rotated archives. In the 1,600-line follow-up the cleaner rotated `clean_syscalls` 27 times in 120 s (≈ 4.7 MB/s of clean trace output (C)), and default retention (`DEFAULT_MAX_ROTATED_FILES = 5`) **pruned 22 archives**. Under production defaults, most trace data from a burst of that size is deleted by design. This is logged on stdout (`pruned output ... archive`).

## 5. Resource utilisation summary (C)

| Workload | CPU % mean | CPU % max | CPU s | RSS mean MB | RSS max MB |
|---|---|---|---|---|---|
| backlog 100 | 2.5 ± 2.7 | 5.1 ± 5.5 | 0.01 ± 0.01 | 8.2 ± 0.6 | 8.5 ± 0.7 |
| backlog 500 | 9.1 ± 6.5 | 16.5 ± 5.8 | 0.05 ± 0.01 | 11.0 ± 1.4 | 12.2 ± 1.3 |
| backlog 1,000 | 9.9 ± 7.6 | 21.9 ± 5.5 | 0.09 ± 0.01 | 13.3 ± 4.6 | 15.9 ± 1.2 |
| backlog 5,000 | 10.8 ± 0.8 | 32.2 ± 11.9 | 0.20 ± 0.01 | 25.7 ± 0.3 | 39.7 ± 4.6 |
| backlog 10,000 | 9.3 ± 1.4 | 32.4 ± 6.5 | 0.36 ± 0.05 | 32.9 ± 2.3 | 42.5 ± 6.5 |
| backlog 50,000 | 11.1 ± 2.9 | 35.5 ± 11.8 | 1.97 ± 0.82 | 44.6 ± 1.2 | 52.6 ± 1.2 |
| 1 sessions | 0.5 ± 0.1 | 6.4 ± 5.4 | 0.11 ± 0.02 | 7.2 ± 0.7 | 7.2 ± 0.7 |
| 5 sessions | 0.7 ± 0.3 | 6.4 ± 5.4 | 0.16 ± 0.05 | 7.1 ± 0.8 | 7.1 ± 0.8 |
| 10 sessions | 0.8 ± 0.2 | 7.6 ± 0.2 | 0.19 ± 0.01 | 7.4 ± 1.1 | 7.5 ± 0.9 |
| 25 sessions | 1.4 ± 1.0 | 7.6 ± 0.2 | 0.31 ± 0.18 | 7.8 ± 0.7 | 7.9 ± 1.0 |
| 50 sessions | 2.4 ± 0.2 | 11.2 ± 0.9 | 0.49 ± 0.04 | 8.1 ± 1.1 | 8.3 ± 1.2 |
| 100 sessions | 3.8 ± 0.2 | 13.9 ± 5.2 | 0.79 ± 0.05 | 9.1 ± 0.7 | 9.6 ± 0.7 |
| rate 100/s | 2.5 ± 0.2 | 7.6 ± 0.0 | 0.28 ± 0.01 | 8.0 ± 0.7 | 8.2 ± 0.5 |
| rate 500/s | 5.3 ± 2.0 | 17.7 ± 5.4 | 0.63 ± 0.14 | 11.0 ± 1.8 | 12.4 ± 2.0 |
| rate 1,000/s | 8.6 ± 2.2 | 30.4 ± 16.3 | 0.96 ± 0.22 | 18.9 ± 12.7 | 28.3 ± 37.0 |
| rate 2,000/s | 16.2 ± 0.3 | 42.7 ± 4.4 | 1.77 ± 0.04 | 30.2 ± 2.5 | 35.2 ± 2.0 |
| rate 5,000/s | 21.9 ± 0.9 | 70.4 ± 22.1 | 2.56 ± 0.08 | 40.4 ± 2.2 | 51.7 ± 2.6 |
| rate 10,000/s | 23.2 ± 0.9 | 63.7 ± 37.0 | 4.55 ± 0.49 | 43.4 ± 1.5 | 53.9 ± 2.0 |
| rate 20,000/s | 18.6 ± 0.7 | 61.6 ± 34.8 | 9.31 ± 0.27 | 48.1 ± 1.7 | 57.1 ± 1.2 |
| sustained 600 s | 2.7 | 15.3 | 16.04 | 16.2 | 19.7 |

The cleaner ran as a single thread in every run (`threads_max` = 1). Memory scales with batch size, from about 7 MB idle to about 53 MB while draining 50,000 commands.

## 6. Detection performance

### 6.1 Built-in labelled scenarios: `blackspider eval-detections` (M)

11 rules defined in `src/detect.rs`; 10 scenarios (3 benign, 7 malicious covering all 11 rules). Output identical across 10 runs: **True**. Process wall time: median 6.44 ms, mean 6.49 ± sd 0.77 ms (start-up included; this is not a per-event latency).

| Scenario | Expected | Detected | Max confidence |
|---|---|---|---|
| benign_developer_maintenance | — | — | 0.0 |
| benign_single_password_typo_and_passwd_head | — | — | 0.0 |
| benign_single_recon_and_cron_read | — | — | 0.0 |
| auth_password_guessing_with_compromise | BS-AUTH-001 | BS-AUTH-001 | 0.91 |
| auth_password_spraying | BS-AUTH-002 | BS-AUTH-002 | 0.84 |
| auth_credential_stuffing_invalid_users | BS-AUTH-003 | BS-AUTH-003 | 0.78 |
| multi_domain_discovery_and_obfuscated_exec | BS-DISC-001, BS-OBF-001 | BS-DISC-001, BS-OBF-001 | 0.8 |
| python_interpreter_download_and_blocked_callback | BS-EXEC-001, BS-C2-001 | BS-EXEC-001, BS-C2-001 | 0.88 |
| persistence_and_credential_access | BS-PERS-001, BS-CRED-001 | BS-PERS-001, BS-CRED-001 | 0.9 |
| ssh_tunneling_lateral_and_destructive_impact | BS-LAT-001, BS-IMP-001 | BS-LAT-001, BS-IMP-001 | 0.88 |

Totals (M): TP 11, FP 0, FN 0, TN 3; precision 1.0, recall 1.0, FPR 0.0, mean positive confidence 0.8383. These are the project's own fixtures, written alongside the rules, so they show the rules work as designed, not how well they generalise.

### 6.2 Live synthetic trials through the running cleaner (supplementary driver)

3 repetitions × 5 trials × 6 kinds, written live. Latency = trigger write → detection record visible.

| Kind | Trials | Expected rule detected (M) | Any alert (M) | Rules fired | Latency p50 / p95 / max ms (C) |
|---|---|---|---|---|---|
| BS-AUTH-001 | 15 | 15 | 15 | BS-AUTH-001 | 371 / 521 / 538 |
| BS-AUTH-002 | 15 | 15 | 15 | BS-AUTH-002 | 617 / 719 / 734 |
| BS-AUTH-003 | 15 | 15 | 15 | BS-AUTH-003 | 632 / 727 / 752 |
| BS-DISC-001 | 15 | 15 | 15 | BS-DISC-001 | 650 / 794 / 819 |
| benign_session | 15 | — | 0 | — | — |
| benign_single_fail | 15 | — | 0 | — | — |

Pooled (C): TP 60, FN 0, benign trials with any alert 0/30; precision 1.0, recall 1.0 (trial-level). Detection latency n=60: mean 491, p50 610, p95 753, p99 798, max 819 ms. Only 4 of the 11 rules are exercised here.

### 6.3 Failed-login flood vs. the 2,048-IP tracking cap (BS-AUTH brute-force)

| Rate /s × distinct IPs | Auth events (M) | IPs with ≥ 5 failures (C, ground truth) | Detections (M) | Auth latency p50 / p99 ms (C) | RSS max MB (C) | Lost |
|---|---|---|---|---|---|---|
| 100 × 1,000 | 1,000 per rep | 0 | 0 ± 0 | 364 ± 25 / 876 ± 549 | 7.4 ± 0.3 | 0 |
| 100 × 4,000 | 1,000 per rep | 0 | 0 ± 0 | 357 ± 20 / 720 ± 73 | 7.3 ± 0.6 | 0 |
| 1,000 × 1,000 | 10,000 per rep | 1,000 | 1,000 ± 0 | 373 ± 38 / 761 ± 37 | 11.1 ± 0.9 | 0 |
| 1,000 × 4,000 | 10,000 per rep | 0 | 0 ± 0 | 383 ± 39 / 748 ± 71 | 9.4 ± 0.8 | 0 |
| 5,000 × 1,000 | 50,000 per rep | 1,000 | 1,000 ± 0 | 407 ± 18 / 810 ± 155 | 19.4 ± 0.6 | 0 |
| 5,000 × 4,000 | 50,000 per rep | 4,000 | 0 ± 0 | 786 ± 1,543 / 2,136 ± 5,648 | 20.8 ± 21.4 | 0 |

With 1,000 IPs each IP reaching ≥ 5 failures was detected once (1,000 detections; 1,000/1,000 recall (C)). With 4,000 IPs in round-robin, **0 of 4,000** were detected at 5,000/s (recall 0 (C)). `bounded_ip()` evicts the oldest IP once 2,048 are tracked (`src/detect.rs:445`), so each IP's counter is reset before its 5th failure. An attacker rotating over more than 2,048 source IPs evades this rule.

## 7. Reliability (supplementary driver, 3 reps each, summed) (M)

| Case | Input | Clean delivered / expected | Telemetry delivered / expected | Auth delivered / expected | Duplicates (clean/tel/auth) | Unexpected outputs | Crashes | Integrity OK |
|---|---|---|---|---|---|---|---|---|
| empty_input | three empty raw files; cleaner run for a fixed 3 s | 0/0 | 0/0 | 0/0 | 0/0/0 | 0 | 0/3 | 0/3 |
| malformed_lines | ~1000 valid commands; 306 garbage lines (8 kinds incl. invalid UTF-8, truncated JSON, empty line) after every  | 2,990/2,990 | 2,990/2,990 | 60/60 | 0/0/0 | 0 | 0/3 | 3/3 |
| missing_fields | 500 valid commands preceded by 20 records each of 10 missing/invalid-field kinds: ['command_no_command_id', 'c | 1,491/1,491 | 1,491/1,491 | 30/30 | 0/0/0 | 120 | 0/3 | 3/3 |
| duplicate_lines | 500 commands; every raw line in all 3 files written twice consecutively (byte-identical) | 1,491/1,491 | 1,491/1,491 | 30/30 | 1,491/1,491/30 | 0 | 0/3 | 3/3 |
| oversized_line | one 3000189-byte command line (> MAX_PARTIAL_LINE_BYTES 2 MiB) first in events.jsonl, then 500 valid commands | 1,491/1,491 | 1,491/1,491 | 30/30 | 0/0/0 | 3 | 0/3 | 3/3 |
| partial_line | 200 commands; the last `command` line is half-written (no newline) for 2 s while the cleaner runs, then comple | 598/598 | 598/598 | 15/15 | 0/0/0 | 0 | 0/3 | 3/3 |
| restart_sigkill | 20000 preloaded commands; cleaner SIGKILLed 3x mid-drain (0.6/0.8/1.0 s after ready), restarted, then drained | 59,979/59,979 | 59,979/59,979 | 300/300 | 19,986/19,986/200 | 0 | 0/3 | 3/3 |

Findings:
- **Malformed lines:** all 8 garbage kinds (invalid UTF-8, truncated JSON, arrays, `null`, empty lines…) were skipped and counted on stderr (e.g. `[cleaner] skipped 178 malformed event line(s)`). No valid record was lost.
- **Missing / invalid fields:** 8 of 10 invalid kinds were rejected. Two were **accepted into `clean_events.jsonl`** (follow-up identification (M)): 20 `command` records **without `command_id`** and 20 records with **`schema_version: 2`**.
- **Duplicates:** byte-identical duplicated raw lines produced duplicated output records 1:1 (1,491 clean / 1,491 telemetry across 3 reps). There is no content dedup.
- **Oversized line:** a 3,000,005-character command (line > `MAX_PARTIAL_LINE_BYTES` = 2 MiB) was **accepted and emitted intact**. The 2 MiB cap applies only to unterminated partial lines, and the complete line fit within one 4 MiB read.
- **Partial line:** a half-written line held for 2 s was completed and processed once. No loss, no duplicate.
- **Empty input:** the cleaner idled without errors. `verify-integrity` then **exits 1** (`opening manifest … No such file or directory`), because no manifest is written until there is input.
- **SIGKILL × 3 during a 20,000-command drain, then restart:** 0 lost in all reps; integrity OK. Duplicates differed by rep: 7,027, 12,959, 0 duplicate telemetry records per rep
  (summed clean/tel/auth duplicates 19,986/19,986/200). Delivery is **at-least-once** after a crash: the batch emitted before the offset checkpoint is re-emitted.
- **Large batches:** the 50,000-command backlog (109 MB raw) and 200,000 commands at 20,000/s were processed with 0 loss (§4.2, §4.4).

## 8. Scalability summary (C)

| Dimension | Level | Throughput | p50 / p99 latency ms | RSS max MB |
|---|---|---|---|---|
| Backlog size | 100 | 1,475 ± 1,021 cmd/s | 79 ± 34 / 79 ± 34 (time-to-output) | 8.5 ± 0.7 |
| Backlog size | 500 | 4,619 ± 1,118 cmd/s | 100 ± 28 / 101 ± 28 (time-to-output) | 12.2 ± 1.3 |
| Backlog size | 1,000 | 6,137 ± 10,677 cmd/s | 309 ± 878 / 311 ± 878 (time-to-output) | 15.9 ± 1.2 |
| Backlog size | 5,000 | 3,932 ± 368 cmd/s | 1,253 ± 135 / 1,262 ± 135 (time-to-output) | 39.7 ± 4.6 |
| Backlog size | 10,000 | 3,032 ± 19 cmd/s | 1,267 ± 188 / 3,107 ± 55 (time-to-output) | 42.5 ± 6.5 |
| Backlog size | 50,000 | 2,921 ± 626 cmd/s | 7,319 ± 1,890 / 17,151 ± 3,348 (time-to-output) | 52.6 ± 1.2 |
| Concurrent sessions | 1 | 1.8 ± 0.1 cmd/s | 1,523 ± 188 / 3,349 ± 1,095 | 7.2 ± 0.7 |
| Concurrent sessions | 10 | 18.5 ± 3.1 cmd/s | 1,347 ± 146 / 2,725 ± 759 | 7.5 ± 0.9 |
| Concurrent sessions | 50 | 98.4 ± 1.5 cmd/s | 460 ± 49 / 1,026 ± 568 | 8.3 ± 1.2 |
| Concurrent sessions | 100 | 196.0 ± 2.1 cmd/s | 507 ± 29 / 981 ± 79 | 9.6 ± 0.7 |
| Offered rate | 1,000/s | 928 ± 67 cmd/s | 929 ± 1,516 / 2,812 ± 7,374 | 28.3 ± 37.0 |
| Offered rate | 5,000/s | 4,450 ± 123 cmd/s | 808 ± 39 / 1,479 ± 132 | 51.7 ± 2.6 |
| Offered rate | 10,000/s | 5,237 ± 337 cmd/s | 4,900 ± 314 / 9,491 ± 1,200 | 53.9 ± 2.0 |
| Offered rate | 20,000/s | 4,040 ± 272 cmd/s | 15,272 ± 2,451 / 39,584 ± 3,371 | 57.1 ± 1.2 |

## 9. Skipped tests

| Test | Reason |
|---|---|
| runners/shell.py overhead + concurrency (fake-shell + strace command capture) | Executes commands inside the real BlackSpider fake-shell (honeypot shell). Forbidden by the benchmark safety rules. |
| scripts/eval-docker-smoke.sh (Docker build, 127.0.0.1:2222 SSH bind, iptables/DOCKER-USER egress, /dev/log auth capture) | Requires sudo/root, host firewall changes and a live SSH listener. Forbidden by the safety rules. |
| Live SSH end-to-end latency (sshd -> fake-shell -> cleaner) | Requires live SSH execution. Forbidden. |
| intent worker benchmarks (config section `intent`) | No runner for them exists in benchmarks/runners/. Not invented. The ML pipeline was only exercised by the opt-in eval_suite test (pass/fail). |
| frontend (bun test / build) | Not part of the honeypot event pipeline. Out of scope for this benchmark. |

## 10. Unavailable metrics

| Metric | Reason |
|---|---|
| Per-event in-process processing latency (pure CPU time per event) | Not instrumented by BlackSpider. Only end-to-end file-to-file latency is measured, and it includes the 500 ms CLEANER_POLL sleep. |
| Syscall-trace drain throughput for 160- and 1600-line traces | The original trace_drain driver missed rotated output files (a harness bug). For 160 lines a follow-up measured the drain (1 rep, 1 s polling). For 1600 lines retention pruned most of the output before it could be counted. |
| Detection accuracy on real attacker traffic | No labelled real-world dataset. Ground truth exists only for the built-in scenarios and the synthetic live trials. |
| Precision/recall per rule for the 7 command-based rules under live streaming | The live trials cover only BS-AUTH-001/002/003 and BS-DISC-001. The other 7 rules are covered by eval-detections only. |
| GPU / network utilisation | Not applicable: comm-agent is network_mode none and uses no GPU. |

## 11. Limitations and harness issues

- trace_size (runners/pipeline.py) stops timing when command_telemetry is complete, before syscall traces are drained. Its drain throughput is not a trace-processing throughput and is reported only as 'time to command telemetry'.
- trace_drain (supplementary driver) reads clean_syscalls.jsonl at a fixed byte offset and misses rotated archives. The 160/1600-line plateaus (1555/155 traces) were artefacts. Confirmed by followup_checks.json.
- runners/pipeline.py overwrites the detailed sustained.json with the summary file of the same name; first/last RSS are taken from sustained_resource_samples.csv instead.
- aggregate.py grouped backlog runs by their actual command count (n=1 per group). build_report.py regroups them by nominal size.
- The reliability/detection driver is supplementary code written for this benchmark (not part of the project). It drives only the release `blackspider` binary.
- The load generator (Python writer and watcher) ran on the same 12-thread laptop as the cleaner, so at ≥ 10,000 cmd/s the generator competes for CPU. The 20,000/s results are a lower bound for the cleaner.
- CPU frequency was not pinned (`powersave` governor) and the machine was not otherwise idle; several levels show outlier repetitions (wide CIs).
- 3 repetitions give wide 95 % CIs (t = 4.30). The sustained and follow-up checks are single runs.
- Synthetic workloads use a fixed set of 20 benign commands and TEST-NET IPs. Real attacker input distributions (long pipelines, binary payloads) were not represented.
- `/usr/bin/time` and `hyperfine` are not installed. Test wall times come from the bash `time` builtin.

## 12. Test execution status

| Suite | Passed | Failed | Ignored | Wall time |
|---|---|---|---|---|
| `cargo_test_default` | 129 | 0 | 1 | 0m6.615s (bash time, from logs/run_all.log) |
| `cargo_test_no_default` | 112 | 0 | 0 | 0m1.134s (bash time, from logs/run_all.log) |
| `cargo_test_eval_suite_ignored_ml` | 1 | 0 | 0 | 0m3.765s (bash time, from logs/run_all.log) |

| Step | Exit code |
|---|---|
| test_default | 0 |
| test_no_default | 0 |
| test_ml_ignored | 0 |
| eval_detections | 0 |
| pipeline_warmup | 0 |
| pipeline_null_harness | 0 |
| pipeline_backlog | 0 |
| pipeline_trace_size | 0 |
| pipeline_scaling | 0 |
| pipeline_rate_sweep | 0 |
| pipeline_auth_flood | 0 |
| pipeline_sustained | 0 |
| copy_pipeline_raw | 0 |
| reliability_detection | 0 |
| trace_drain | 0 |
| aggregate | 0 |
| followup_checks | 0 |
| batch_probe | 0 |

## 13. Files

| Path (relative to this directory) | Content |
|---|---|
| `benchmark-results.md` | this report |
| `benchmark-results.json` | machine-readable results (same numbers, provenance-labelled) |
| `commands.log` | exact commands and exit codes |
| `config/` | config overrides used (`run.json`, `warmup_backlog.json`, `batch_probe.json`) |
| `drivers/` | `run_all.sh`, `eval_detections_timing.py`, supplementary `reliability_detection.py`, `followup_checks.py`, `aggregate.py`, `build_report.py` |
| `logs/` | stdout/stderr of every step (cargo tests, pipeline, reliability, trace_drain, follow-ups, batch probe) |
| `raw/environment.json` | hardware/software capture |
| `raw/pipeline/` | per-run CSV/JSON and per-command latency CSVs for every pipeline experiment |
| `raw/warmup/` | discarded warm-up run |
| `raw/eval_detections*.json` | `eval-detections` output and timings |
| `raw/reliability.json`, `raw/detection_live.json`, `raw/trace_drain.json` | supplementary driver outputs |
| `raw/followup_checks.json`, `raw/followup/` | rotation/unexpected-record diagnostics with cleaner logs and manifests |
| `raw/batch_probe/` | batch-probe outputs, `batch_sizes.json`, kept manifests and cleaner logs |
| `raw/aggregate_intermediate.json` | output of `aggregate.py` (backlog grouping superseded by `benchmark-results.json`) |

