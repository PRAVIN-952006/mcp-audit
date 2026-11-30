import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { auditParsedSources, parseMcpJsonContent, type AuditReport, type ParsedMcpSource } from "../src/index.ts";

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const DIST_CLI = path.join(REPO_ROOT, "dist", "cli.js");

export function parseObj(obj: unknown, name = "test.json"): ParsedMcpSource {
  return parseMcpJsonContent(JSON.stringify(obj), name, "Test");
}

export function audit(obj: unknown): AuditReport {
  return auditParsedSources([parseObj(obj)]);
}

export function ruleIds(obj: unknown): Set<string> {
  return new Set(audit(obj).findings.map((f) => f.ruleId));
}

export interface ToolSpec {
  name: string;
  description?: string;
  inputSchema?: unknown;
  title?: string;
  annotations?: unknown;
  outputSchema?: unknown;
}

export function tool(name: string, description = "", inputSchema: unknown = { type: "object", properties: {} }): ToolSpec {
  return { name, description, inputSchema };
}

/** A stdio server entry with an absolute, pinned-looking command so only tool rules fire. */
export function toolServer(tools: unknown[]): Record<string, unknown> {
  return { command: "/usr/local/bin/mcp-server", tools };
}

export function withTools(servers: Record<string, unknown[]>): unknown {
  const mcpServers: Record<string, unknown> = {};
  for (const [name, tools] of Object.entries(servers)) mcpServers[name] = toolServer(tools);
  return { mcpServers };
}

export function encodeTags(text: string): string {
  return Array.from(text, (ch) => String.fromCodePoint(0xe0000 + ch.charCodeAt(0))).join("");
}

/** "Emoji smuggling": each UTF-8 byte becomes a variation selector (VS1-VS256). */
export function encodeVariationSelectors(text: string): string {
  return [...new TextEncoder().encode(text)].map((b) => String.fromCodePoint(b < 16 ? 0xfe00 + b : 0xe0100 + b - 16)).join("");
}

const createdDirs: string[] = [];
process.on("exit", () => {
  for (const d of createdDirs) fs.rmSync(d, { recursive: true, force: true });
});

/** Creates a temp dir that is removed when the test process exits. */
export function tmpDir(prefix = "mcp-audit-test-"): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  createdDirs.push(dir);
  return dir;
}

export interface CliResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

export function runCli(args: string[], opts: { cwd?: string; env?: NodeJS.ProcessEnv; input?: string } = {}): CliResult {
  const res = spawnSync(process.execPath, [DIST_CLI, ...args], {
    cwd: opts.cwd ?? REPO_ROOT,
    env: opts.env ?? { ...process.env, NO_COLOR: "1" },
    encoding: "utf8",
    input: opts.input,
    timeout: 60_000,
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

export interface MockHttpServer {
  url: string;
  port: number;
  requests: Array<{ method: string; url: string; headers: http.IncomingHttpHeaders; body: unknown }>;
  close: () => Promise<void>;
}

export type MockHandler = (body: Record<string, unknown>, res: http.ServerResponse, req: http.IncomingMessage) => void;

export function startHttpServer(handler: MockHandler, host = "127.0.0.1"): Promise<MockHttpServer> {
  const requests: MockHttpServer["requests"] = [];
  const server = http.createServer((req, res) => {
    let data = "";
    req.on("data", (c: Buffer) => (data += c.toString("utf8")));
    req.on("end", () => {
      let body: unknown = {};
      try {
        body = data ? JSON.parse(data) : {};
      } catch {
        body = { raw: data };
      }
      requests.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, body });
      handler(body as Record<string, unknown>, res, req);
    });
  });
  return new Promise((resolve) => {
    server.listen(0, host, () => {
      const { port } = server.address() as { port: number };
      resolve({
        url: `http://${host}:${port}/mcp`,
        port,
        requests,
        close: () =>
          new Promise<void>((r) => {
            server.closeAllConnections();
            server.close(() => r());
          }),
      });
    });
  });
}

export function rpcResult(id: unknown, result: unknown): string {
  return JSON.stringify({ jsonrpc: "2.0", id, result });
}

export const INIT_RESULT = { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "mock", version: "1.0.0" } };

/** Builds `node -e` source for a newline-delimited JSON-RPC stdio server. `onMessage` is JS source taking (m, send). */
export function stdioServerScript(onMessage: string): string {
  return [
    "const send = (o) => process.stdout.write(JSON.stringify(o) + '\\n');",
    "let buf = '';",
    "process.stdin.on('data', (c) => { buf += c; let i; while ((i = buf.indexOf('\\n')) !== -1) { const line = buf.slice(0, i); buf = buf.slice(i + 1); if (!line.trim()) continue; const m = JSON.parse(line); (" + onMessage + ")(m, send); } });",
  ].join("\n");
}

export function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export async function waitFor(predicate: () => boolean, timeoutMs = 3000, stepMs = 25): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await new Promise((r) => setTimeout(r, stepMs));
  }
  return predicate();
}
