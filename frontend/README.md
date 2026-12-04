# BlackSpider Analyst Console (Frontend)

Pure black-and-white React + Bun workbench for inspecting live BlackSpider honeypot telemetry (`auth_events.jsonl`, `clean_events.jsonl`, `command_telemetry.jsonl`, `clean_syscalls.jsonl`, `network_attempts.jsonl`, `detections.jsonl`, `intent_output_log.jsonl`, `intent_full_output.jsonl`, and `storage_status.json`) with zero mock data.

## Commands

```bash
bun install --frozen-lockfile
bun test        # unit, parser & UI render tests
bun run build   # production static bundle in dist/
bun dev         # local dev server (binds 127.0.0.1 by default)
bun start       # production server (binds 127.0.0.1 by default)
```

## Telemetry sources

- **Live `agent_output/` (default)**: The console starts in live-idle mode and automatically polls `GET /api/telemetry` every 3 seconds from `BLACKSPIDER_OUTPUT_DIR` (or `../agent_output`). Pass `?source=fixture` to inspect `../fixtures/analyst_sample`.
- **Authenticated `blackspider analyst` API**: Connect to a running `blackspider analyst` server (`http://127.0.0.1:8787`) using its Bearer token via the Source dialog.
- **Browser dropzone**: Drop raw/cleaned `.jsonl` files or an exported `blackspider-investigation-v1.json` snapshot directly into the browser (parsed locally; no external uploads).
