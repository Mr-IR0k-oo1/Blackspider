import { serve } from "bun";
import { existsSync } from "node:fs";
import { lstat, readFile } from "node:fs/promises";
import path from "node:path";
import index from "./index.html";

const MAX_TELEMETRY_BYTES = 2 * 1024 * 1024;
const ALLOWED_FILES = {
  intentSummaryText: "intent_output_log.jsonl",
  intentFullText: "intent_full_output.jsonl",
  cleanEventsText: "clean_events.jsonl",
  commandTelemetryText: "command_telemetry.jsonl",
  cleanSyscallsJsonlText: "clean_syscalls.jsonl",
  authEventsText: "auth_events.jsonl",
  networkAttemptsText: "network_attempts.jsonl",
  detectionsText: "detections.jsonl",
  storageStatusText: "storage_status.json",
  syscallsText: "clean_syscalls.log",
} as const;

async function readBoundedTail(filePath: string): Promise<string | undefined> {
  if (!existsSync(filePath)) return undefined;
  const info = await lstat(filePath);
  if (info.isSymbolicLink() || !info.isFile()) return undefined;
  if (info.size <= MAX_TELEMETRY_BYTES) {
    return await readFile(filePath, "utf8");
  }
  const buf = await readFile(filePath);
  const sliced = buf.subarray(buf.length - MAX_TELEMETRY_BYTES).toString("utf8");
  const firstNewline = sliced.indexOf("\n");
  return firstNewline >= 0 ? sliced.slice(firstNewline + 1) : sliced;
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1";
}

const server = serve({
  hostname: process.env.HOST || "127.0.0.1",
  ...(process.env.PORT ? { port: Number(process.env.PORT) } : {}),
  routes: {
    "/*": index,

    "/api/telemetry": {
      async GET(req) {
        const url = new URL(req.url);
        const source = url.searchParams.get("source");
        const candidateDir =
          source === "fixture"
            ? path.resolve(import.meta.dir, "../../fixtures/analyst_sample")
            : process.env.BLACKSPIDER_OUTPUT_DIR
              ? path.resolve(process.env.BLACKSPIDER_OUTPUT_DIR)
              : path.resolve(import.meta.dir, "../../agent_output");

        if (!existsSync(candidateDir)) {
          return Response.json(
            {
              available: false,
              message: `No telemetry directory found at ${path.basename(candidateDir)}/. Start the BlackSpider agent, try the built-in fixture, or drop JSONL files below.`,
            },
            { status: 200 }
          );
        }

        const files: Record<string, string | undefined> = {};
        for (const [key, filename] of Object.entries(ALLOWED_FILES)) {
          files[key] = await readBoundedTail(path.join(candidateDir, filename));
        }

        const hasData = Boolean(
          files.intentSummaryText ||
            files.cleanEventsText ||
            files.commandTelemetryText ||
            files.detectionsText ||
            files.authEventsText
        );
        return Response.json({
          available: hasData,
          source: source === "fixture" ? "fixture" : "agent_output",
          message: hasData
            ? undefined
            : `${path.basename(candidateDir)}/ exists, but no BlackSpider telemetry records were found yet.`,
          files,
        });
      },
    },

    "/api/analyst-snapshot": {
      async GET(req) {
        const url = new URL(req.url);
        const targetBase = url.searchParams.get("baseUrl") || "http://127.0.0.1:8787";
        const auth = req.headers.get("authorization");
        if (!auth || !auth.toLowerCase().startsWith("bearer ")) {
          return Response.json({ error: "Authorization: Bearer <token> header required" }, { status: 401 });
        }

        let parsedTarget: URL;
        try {
          parsedTarget = new URL(targetBase);
        } catch {
          return Response.json({ error: "Invalid analyst baseUrl" }, { status: 400 });
        }
        if ((parsedTarget.protocol !== "http:" && parsedTarget.protocol !== "https:") || !isLoopbackHost(parsedTarget.hostname)) {
          return Response.json(
            { error: "Analyst API proxy permits loopback targets (127.0.0.1 / localhost / ::1) only" },
            { status: 403 }
          );
        }

        try {
          const snapUrl = new URL("/api/v1/snapshot", parsedTarget.origin);
          const snapRes = await fetch(snapUrl.toString(), {
            headers: { Authorization: auth },
          });
          if (!snapRes.ok) {
            const errBody = await snapRes.text();
            return new Response(errBody, {
              status: snapRes.status,
              headers: { "Content-Type": snapRes.headers.get("content-type") || "application/json" },
            });
          }
          const snapshot = (await snapRes.json()) as { commands?: Array<{ command_id?: string; trace_ref?: string }> };
          const tracesByCommandId: Record<string, unknown> = {};
          const tracedCmds = (snapshot.commands ?? []).filter(c => c.command_id && c.trace_ref).slice(0, 64);
          await Promise.all(
            tracedCmds.map(async cmd => {
              const cid = cmd.command_id!;
              const traceRes = await fetch(new URL(`/api/v1/traces/${encodeURIComponent(cid)}`, parsedTarget.origin).toString(), {
                headers: { Authorization: auth },
              });
              if (traceRes.ok) {
                const traceData = (await traceRes.json()) as { lines?: unknown };
                if (Array.isArray(traceData.lines)) {
                  tracesByCommandId[cid] = traceData.lines;
                }
              }
            })
          );

          return Response.json({ snapshot, tracesByCommandId });
        } catch (err) {
          return Response.json(
            { error: err instanceof Error ? err.message : "Failed to connect to blackspider analyst" },
            { status: 502 }
          );
        }
      },
    },
  },

  development: process.env.NODE_ENV !== "production" && {
    hmr: true,
    console: true,
  },
});

console.log(`BlackSpider console running at ${server.url}`);
