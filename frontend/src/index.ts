import { serve } from "bun";
import { existsSync } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import index from "./index.html";

const MAX_TELEMETRY_BYTES = 2 * 1024 * 1024;
const ALLOWED_FILES = {
  intentSummaryText: "intent_output_log.jsonl",
  intentFullText: "intent_full_output.jsonl",
  cleanEventsText: "clean_events.jsonl",
  syscallsText: "clean_syscalls.log",
} as const;

async function readBoundedTail(filePath: string): Promise<string | undefined> {
  if (!existsSync(filePath)) return undefined;
  const info = await stat(filePath);
  if (!info.isFile()) return undefined;
  if (info.size <= MAX_TELEMETRY_BYTES) {
    return await readFile(filePath, "utf8");
  }
  const buf = await readFile(filePath);
  const sliced = buf.subarray(buf.length - MAX_TELEMETRY_BYTES).toString("utf8");
  const firstNewline = sliced.indexOf("\n");
  return firstNewline >= 0 ? sliced.slice(firstNewline + 1) : sliced;
}

const server = serve({
  ...(process.env.HOST ? { hostname: process.env.HOST } : {}),
  ...(process.env.PORT ? { port: Number(process.env.PORT) } : {}),
  routes: {
    "/*": index,

    "/api/telemetry": {
      async GET() {
        const candidateDir = process.env.BLACKSPIDER_OUTPUT_DIR
          ? path.resolve(process.env.BLACKSPIDER_OUTPUT_DIR)
          : path.resolve(import.meta.dir, "../../agent_output");

        if (!existsSync(candidateDir)) {
          return Response.json(
            {
              available: false,
              message: `No agent_output directory found at ${path.basename(candidateDir)}/. Using sample snapshot or browser file import.`,
            },
            { status: 200 }
          );
        }

        const files: Record<string, string | undefined> = {};
        for (const [key, filename] of Object.entries(ALLOWED_FILES)) {
          files[key] = await readBoundedTail(path.join(candidateDir, filename));
        }

        const hasData = Boolean(files.intentSummaryText || files.cleanEventsText);
        return Response.json({
          available: hasData,
          message: hasData
            ? undefined
            : "agent_output/ exists, but no clean_events.jsonl or intent_output_log.jsonl entries were found yet.",
          files,
        });
      },
    },

    "/api/hello": {
      async GET() {
        return Response.json({
          message: "Hello, world!",
          method: "GET",
        });
      },
      async PUT() {
        return Response.json({
          message: "Hello, world!",
          method: "PUT",
        });
      },
    },

    "/api/hello/:name": async req => {
      const name = req.params.name;
      return Response.json({
        message: `Hello, ${name}!`,
      });
    },
  },

  development: process.env.NODE_ENV !== "production" && {
    hmr: true,
    console: true,
  },
});

console.log(`BlackSpider console running at ${server.url}`);
