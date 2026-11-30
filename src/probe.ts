import { spawn, type ChildProcess } from "node:child_process";
import { lookup as dnsLookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { StringDecoder } from "node:string_decoder";
import { normalizeTools } from "./discover.ts";
import { PROBE_BLOCKED_ENV_KEYS } from "./policy.ts";
import type { McpServerConfig, McpToolDefinition } from "./types.ts";
import { escapeUntrustedText } from "./unicode.ts";
import { TOOL_VERSION } from "./version.ts";

export interface ProbeResult {
  server: string;
  transport: "stdio" | "http";
  tools: McpToolDefinition[];
  protocolVersion?: string;
  error?: string;
}

export interface ProbeSecurityOptions {
  /** Allow probing RFC1918/private/loopback network endpoints over HTTP (default: false). Metadata endpoints stay blocked. */
  allowPrivateNetwork?: boolean;
  /** Maximum bytes accepted per HTTP response body, and in total from a stdio server's stdout (default: 4 MiB). */
  maxBytes?: number;
  /** Maximum `tools/list` pages followed via `nextCursor` (default: 50). */
  maxToolPages?: number;
}

export const DEFAULT_MAX_PROBE_BYTES = 4 * 1024 * 1024;
export const DEFAULT_MAX_TOOL_PAGES = 50;
/** Upper bound accepted for a per-server probe timeout (Node timers overflow above 2^31-1 ms). */
export const MAX_PROBE_TIMEOUT_MS = 10 * 60 * 1000;
const PROBE_PROTOCOL_VERSION = "2025-06-18";

const SAFE_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "TMPDIR",
  "TEMP",
  "TMP",
  "LANG",
  "LC_ALL",
  "TERM",
  "SYSTEMROOT",
  "COMSPEC",
] as const;

/** Kept for API compatibility: keys a probed server never receives from the scanned config. */
export const BLOCKED_OVERRIDE_ENV_KEYS: ReadonlySet<string> = PROBE_BLOCKED_ENV_KEYS;

interface JsonRpcMessage {
  jsonrpc?: unknown;
  id?: unknown;
  method?: unknown;
  result?: unknown;
  error?: unknown;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Server-controlled text (error messages, ids) is escaped and clipped before it reaches reports or terminals. */
function untrusted(text: unknown, max = 200): string {
  const s = typeof text === "string" ? text : JSON.stringify(text) ?? String(text);
  return escapeUntrustedText(s.length > max ? `${s.slice(0, max)}...` : s);
}

function rpcErrorMessage(err: unknown): string {
  return isRecord(err) && typeof err["message"] === "string" ? untrusted(err["message"]) : "unknown";
}

/** A JSON-RPC response (not a server->client request/notification) whose id matches ours; numeric-string ids are accepted like the MCP SDK does. */
function isResponseFor(msg: unknown, id: number): msg is JsonRpcMessage {
  if (!isRecord(msg) || msg["method"] !== undefined) return false;
  if (!("result" in msg) && !("error" in msg)) return false;
  const rid = msg["id"];
  return (typeof rid === "number" || (typeof rid === "string" && rid.trim() !== "")) && Number(rid) === id;
}

function findResponse(payload: unknown, id: number): JsonRpcMessage | undefined {
  if (Array.isArray(payload)) return payload.find((m) => isResponseFor(m, id)) as JsonRpcMessage | undefined;
  return isResponseFor(payload, id) ? payload : undefined;
}

function hasNul(s: string): boolean {
  return s.includes("\u0000");
}

function buildSanitizedEnv(overrides?: Record<string, string>): Record<string, string> {
  const safe: Record<string, string> = {};
  for (const key of SAFE_ENV_ALLOWLIST) {
    const val = process.env[key];
    if (typeof val === "string") safe[key] = val;
  }
  if (overrides) {
    for (const [k, v] of Object.entries(overrides)) {
      // A name containing "=" would be split by the OS into a different variable
      // (e.g. "NODE_OPTIONS=--require=x" -> NODE_OPTIONS), bypassing the denylist.
      if (!k || k.includes("=") || hasNul(k) || typeof v !== "string" || hasNul(v)) continue;
      if (PROBE_BLOCKED_ENV_KEYS.has(k.toUpperCase())) continue;
      safe[k] = v;
    }
  }
  return safe;
}

function parseIpv6Hextets(ipv6Host: string): number[] | undefined {
  if (isIP(ipv6Host) !== 6) return undefined;
  let addr = ipv6Host;
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const v4Parts = addr.slice(lastColon + 1).split(".").map((p) => Number.parseInt(p, 10));
    if (v4Parts.length !== 4 || v4Parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return undefined;
    }
    const hi = ((v4Parts[0]! << 8) | v4Parts[1]!).toString(16);
    const lo = ((v4Parts[2]! << 8) | v4Parts[3]!).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return undefined;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return undefined;
  if (halves.length === 2 && missing < 0) return undefined;
  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return undefined;
  const hextets = groups.map((g) => Number.parseInt(g, 16));
  if (hextets.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return undefined;
  return hextets;
}

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function extractMappedIpv4FromHextets(h: number[]): string | undefined {
  const [h0, h1, h2, h3, h4, h5, h6, h7] = h as [number, number, number, number, number, number, number, number];
  if (h0 === 0x2002) return hextetsToIpv4(h1, h2);
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {
    return hextetsToIpv4(h6, h7);
  }
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) {
    return hextetsToIpv4(h6, h7);
  }
  if (h0 === 0x0064 && h1 === 0xff9b && ((h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) || h2 === 0x0001)) {
    return hextetsToIpv4(h6, h7);
  }
  if (h0 === 0x2001 && h1 === 0x0000) {
    return hextetsToIpv4(h6 ^ 0xffff, h7 ^ 0xffff);
  }
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && (h6 !== 0 || h7 > 1)) {
    return hextetsToIpv4(h6, h7);
  }
  return undefined;
}

function isPrivateIpv4(ipv4: string): boolean {
  return (
    ipv4.startsWith("0.") ||
    ipv4.startsWith("127.") ||
    ipv4.startsWith("169.254.") ||
    ipv4.startsWith("10.") ||
    ipv4.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ipv4) ||
    /^100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\./.test(ipv4)
  );
}

function checkIpAddress(ip: string, allowPrivateNetwork: boolean, requireValidIp = false): string | undefined {
  const noBrackets = ip.toLowerCase().replace(/^\[|\]$/g, "");
  const hasZone = noBrackets.includes("%");
  const normalized = (hasZone ? noBrackets.split("%")[0] : noBrackets) ?? "";
  const ipVersion = isIP(normalized);
  if (hasZone && ipVersion !== 6) {
    return `Blocked invalid scoped IP target: ${untrusted(noBrackets)}`;
  }
  if (requireValidIp && ipVersion === 0) {
    return `Blocked unparseable resolved IP address: ${untrusted(noBrackets)}`;
  }
  const hextets = ipVersion === 6 ? parseIpv6Hextets(normalized) : undefined;
  const mappedIpv4 = hextets ? extractMappedIpv4FromHextets(hextets) : undefined;
  if (normalized === "169.254.169.254" || mappedIpv4 === "169.254.169.254") {
    return `Blocked cloud metadata endpoint: ${normalized}`;
  }
  if (hextets && hextets[0] === 0xfd00 && hextets[1] === 0x0ec2 && hextets.slice(2, 7).every((x) => x === 0) && hextets[7] === 0x0254) {
    return `Blocked cloud metadata endpoint: ${normalized}`;
  }
  if (!allowPrivateNetwork) {
    if (ipVersion === 4 && isPrivateIpv4(normalized)) {
      return `Blocked private/link-local/loopback probe target: ${normalized}`;
    }
    if (ipVersion === 6) {
      if (!hextets) {
        return `Blocked unparseable IPv6 probe target: ${untrusted(normalized)}`;
      }
      if (mappedIpv4 && isPrivateIpv4(mappedIpv4)) {
        return `Blocked private/link-local/loopback probe target: ${normalized}`;
      }
      const [h0, h1, h2, h3, h4, h5, h6, h7] = hextets as [number, number, number, number, number, number, number, number];
      const isUnspecified = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && h7 === 0;
      const isLoopback = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && h7 === 1;
      const isLinkLocal = (h0 & 0xffc0) === 0xfe80;
      const isUniqueLocal = (h0 & 0xfe00) === 0xfc00;
      const isMulticast = (h0 & 0xff00) === 0xff00;
      if (isUnspecified || isLoopback || isLinkLocal || isUniqueLocal || isMulticast) {
        return `Blocked private/link-local/loopback probe target: ${normalized}`;
      }
    }
  }
  return undefined;
}

export function validateProbeUrl(rawUrl: string, allowPrivateNetwork: boolean): string | undefined {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return "Invalid probe URL";
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return `Unsupported probe URL protocol: ${untrusted(parsed.protocol)}`;
  }
  if (parsed.username || parsed.password) {
    return "Refusing to probe a URL with embedded credentials (move them to headers)";
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (host === "metadata.google.internal" || host === "metadata") {
    return `Blocked cloud metadata endpoint: ${host}`;
  }
  if (!allowPrivateNetwork && (host === "localhost" || host.endsWith(".localhost"))) {
    return `Blocked private/link-local/loopback probe target: ${host}`;
  }
  return checkIpAddress(host, allowPrivateNetwork);
}

interface ResolvedHost {
  address: string;
  family: 4 | 6;
}

function abortError(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error("The operation was aborted");
}

/** Resolves the host (bounded by the probe deadline) and rejects if ANY address is private/metadata. */
async function resolveAndValidateHost(rawUrl: string, allowPrivateNetwork: boolean, signal: AbortSignal): Promise<ResolvedHost[]> {
  const parsed = new URL(rawUrl);
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  const literal = host.split("%")[0] ?? "";
  const literalFamily = isIP(literal);
  if (literalFamily !== 0) return [{ address: literal, family: literalFamily as 4 | 6 }];

  const lookup = dnsLookup(host, { all: true, verbatim: true });
  lookup.catch(() => undefined);
  const aborted = new Promise<never>((_, reject) => {
    if (signal.aborted) reject(abortError(signal));
    signal.addEventListener("abort", () => reject(abortError(signal)), { once: true });
  });
  let records: Array<{ address: string; family: number }>;
  try {
    records = await Promise.race([lookup, aborted]);
  } catch (err: unknown) {
    if (signal.aborted) throw err;
    throw new Error(`DNS resolution failed for ${untrusted(host)}: ${err instanceof Error ? untrusted(err.message) : "unknown error"}`);
  }
  if (records.length === 0) throw new Error(`DNS resolution returned no addresses for ${untrusted(host)}`);
  for (const rec of records) {
    const ipErr = checkIpAddress(rec.address, allowPrivateNetwork, true);
    if (ipErr) throw new Error(`${ipErr} (resolved from ${untrusted(host)})`);
  }
  return records.map((r) => ({ address: r.address, family: r.family === 6 ? 6 : 4 }));
}

type LookupCallback = (err: NodeJS.ErrnoException | null, address: string | Array<{ address: string; family: number }>, family?: number) => void;

/**
 * A `lookup` that only ever returns the pre-validated addresses (no second DNS query, so no
 * rebinding). It honors `{ all: true }`, which Node uses for Happy Eyeballs (autoSelectFamily).
 */
function pinnedLookup(records: ResolvedHost[]) {
  return (_hostname: string, options: { all?: boolean } | number | undefined, callback: LookupCallback): void => {
    if (typeof options === "object" && options?.all) {
      callback(null, records.map((r) => ({ address: r.address, family: r.family })));
      return;
    }
    const first = records[0]!;
    callback(null, first.address, first.family);
  };
}

/** Request headers the scanned config may not override: they control framing/routing of our own request. */
const FORBIDDEN_CONFIG_HEADERS = new Set(["host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer", "expect"]);

interface RawHttpResponse {
  status: number;
  headers: Headers;
  body: AsyncIterable<Uint8Array>;
  cancel: () => void;
}

/** POST using only pre-validated addresses while keeping the original Host header and TLS SNI/certificate hostname (DNS pinning). */
function pinnedPost(rawUrl: string, pin: ResolvedHost[], headers: Record<string, string>, body: string, signal: AbortSignal): Promise<RawHttpResponse> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(rawUrl);
    const isHttps = parsed.protocol === "https:";
    const bareHost = parsed.hostname.replace(/^\[|\]$/g, "");
    const reqHeaders: Record<string, string> = { ...headers, host: parsed.host, "content-length": String(Buffer.byteLength(body, "utf8")) };
    const options: https.RequestOptions = {
      hostname: bareHost,
      port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
      path: `${parsed.pathname}${parsed.search}`,
      method: "POST",
      headers: reqHeaders,
      signal,
      agent: false,
      lookup: pinnedLookup(pin) as unknown as https.RequestOptions["lookup"],
    };
    if (isHttps && isIP(bareHost) === 0) options.servername = bareHost;
    const req = (isHttps ? https : http).request(options, (res) => {
      const responseHeaders = new Headers();
      for (const [k, v] of Object.entries(res.headers)) {
        try {
          if (typeof v === "string") responseHeaders.set(k, v);
          else if (Array.isArray(v)) responseHeaders.set(k, v.join(", "));
        } catch {
          // drop header values that WHATWG Headers rejects
        }
      }
      res.on("error", () => undefined);
      resolve({
        status: res.statusCode ?? 0,
        headers: responseHeaders,
        body: res as AsyncIterable<Uint8Array>,
        cancel: () => res.destroy(),
      });
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function fetchPost(fetchImpl: typeof fetch, url: string, headers: Record<string, string>, body: string, signal: AbortSignal): Promise<RawHttpResponse> {
  const res = await fetchImpl(url, { method: "POST", headers, body, redirect: "error", signal });
  const stream = res.body;
  const reader = stream?.getReader();
  const iterable: AsyncIterable<Uint8Array> = {
    async *[Symbol.asyncIterator]() {
      if (!reader) {
        const text = await res.text();
        if (text) yield Buffer.from(text, "utf8");
        return;
      }
      for (;;) {
        const { done, value } = await reader.read();
        if (done) return;
        if (value) yield value;
      }
    },
  };
  return {
    status: res.status,
    headers: res.headers,
    body: iterable,
    cancel: () => {
      reader?.cancel().catch(() => undefined);
    },
  };
}

function sizeError(maxBytes: number): Error {
  return new Error(`HTTP response exceeds max size limit (${maxBytes} bytes)`);
}

/**
 * Reads a JSON or SSE response until the JSON-RPC response with `id` is found, enforcing `maxBytes`
 * across the whole body. SSE events are parsed incrementally per the HTML spec (multi-line `data:`
 * joined with "\n", comments ignored, only default/"message" events, like the MCP SDK), and the stream
 * is cancelled as soon as the response arrives so servers that keep SSE streams open cannot stall the probe.
 */
async function readRpcResponse(res: RawHttpResponse, id: number, maxBytes: number, what: string): Promise<JsonRpcMessage> {
  const declared = res.headers.get("content-length");
  if (declared && Number(declared) > maxBytes) {
    res.cancel();
    throw sizeError(maxBytes);
  }
  const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
  const decoder = new TextDecoder("utf-8");
  let total = 0;
  try {
    if (contentType.includes("text/event-stream")) {
      let buffer = "";
      let dataLines: string[] = [];
      let eventType = "";
      const dispatch = (): JsonRpcMessage | undefined => {
        const data = dataLines.join("\n");
        const type = eventType;
        dataLines = [];
        eventType = "";
        if (!data || (type !== "" && type !== "message")) return undefined;
        try {
          return findResponse(JSON.parse(data) as unknown, id);
        } catch {
          return undefined;
        }
      };
      const handleLine = (line: string): JsonRpcMessage | undefined => {
        if (line === "") return dispatch();
        if (line.startsWith(":")) return undefined;
        const colon = line.indexOf(":");
        const field = colon === -1 ? line : line.slice(0, colon);
        let value = colon === -1 ? "" : line.slice(colon + 1);
        if (value.startsWith(" ")) value = value.slice(1);
        if (field === "data") dataLines.push(value);
        else if (field === "event") eventType = value;
        return undefined;
      };
      for await (const chunk of res.body) {
        total += chunk.byteLength;
        if (total > maxBytes) throw sizeError(maxBytes);
        buffer += decoder.decode(chunk, { stream: true });
        let m: RegExpExecArray | null;
        const lineRe = /\r\n|\r|\n/g;
        let consumed = 0;
        while ((m = lineRe.exec(buffer)) !== null) {
          if (m[0] === "\r" && m.index === buffer.length - 1) break; // possible split CRLF
          const hit = handleLine(buffer.slice(consumed, m.index));
          consumed = m.index + m[0].length;
          if (hit) return hit;
        }
        buffer = buffer.slice(consumed);
      }
      buffer += decoder.decode();
      for (const line of buffer.split(/\r\n|\r|\n/)) {
        const hit = handleLine(line);
        if (hit) return hit;
      }
      const last = dispatch();
      if (last) return last;
      throw new Error(`No JSON-RPC response with id ${id} in SSE stream for ${what}`);
    }

    const chunks: Uint8Array[] = [];
    for await (const chunk of res.body) {
      total += chunk.byteLength;
      if (total > maxBytes) throw sizeError(maxBytes);
      chunks.push(chunk);
    }
    const text = decoder.decode(Buffer.concat(chunks)).trim();
    if (!text) throw new Error(`Empty HTTP response body for ${what}`);
    let payload: unknown;
    try {
      payload = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text);
    } catch {
      throw new Error(`Malformed JSON-RPC response for ${what} (invalid JSON)`);
    }
    const hit = findResponse(payload, id);
    if (!hit) throw new Error(`No JSON-RPC response with id ${id} for ${what}`);
    return hit;
  } finally {
    res.cancel();
  }
}

function errorText(err: unknown): string {
  if (err instanceof Error) {
    if (err.name === "AbortError" || /aborted/i.test(err.message)) return "aborted";
    return untrusted(err.message, 300);
  }
  return untrusted(String(err), 300);
}

/**
 * Probes a remote Streamable-HTTP / SSE MCP server via JSON-RPC 2.0
 * (`initialize` -> `notifications/initialized` -> paginated `tools/list`).
 * The whole probe (DNS included) is bounded by `timeoutMs`; redirects are never followed.
 */
export async function probeHttpServer(
  serverName: string,
  config: McpServerConfig,
  timeoutMs = 5000,
  fetchImpl: typeof fetch = fetch,
  securityOptions?: ProbeSecurityOptions
): Promise<ProbeResult> {
  const fail = (error: string, protocolVersion?: string, tools: McpToolDefinition[] = []): ProbeResult => ({
    server: serverName,
    transport: "http",
    tools,
    ...(protocolVersion ? { protocolVersion } : {}),
    error,
  });
  if (!config.url) return fail("No remote URL configured");

  const maxBytes = securityOptions?.maxBytes ?? DEFAULT_MAX_PROBE_BYTES;
  const maxPages = securityOptions?.maxToolPages ?? DEFAULT_MAX_TOOL_PAGES;
  const allowPrivate = securityOptions?.allowPrivateNetwork ?? false;
  const effectiveTimeout = Math.min(Math.max(1, Math.floor(timeoutMs)), MAX_PROBE_TIMEOUT_MS);
  const urlError = validateProbeUrl(config.url, allowPrivate);
  if (urlError) return fail(urlError);
  const url = config.url;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error(`Timed out after ${effectiveTimeout}ms`)), effectiveTimeout);
  let protocolVersion: string | undefined;
  const tools: McpToolDefinition[] = [];

  try {
    const pin = fetchImpl === fetch ? await resolveAndValidateHost(url, allowPrivate, controller.signal) : undefined;
    const baseHeaders: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    };
    for (const [k, v] of Object.entries(config.headers ?? {})) {
      if (!FORBIDDEN_CONFIG_HEADERS.has(k.toLowerCase())) baseHeaders[k] = v;
    }
    const post = (headers: Record<string, string>, payload: Record<string, unknown>): Promise<RawHttpResponse> => {
      const body = JSON.stringify(payload);
      return pin ? pinnedPost(url, pin, headers, body, controller.signal) : fetchPost(fetchImpl, url, headers, body, controller.signal);
    };
    const expectOk = (res: RawHttpResponse, what: string): void => {
      if (res.status >= 200 && res.status < 300) return;
      res.cancel();
      if (res.status >= 300 && res.status < 400) throw new Error(`HTTP redirect blocked (${res.status}) on ${what}`);
      throw new Error(`HTTP ${res.status} on ${what}`);
    };

    const initRes = await post(baseHeaders, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: PROBE_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "mcp-audit", version: TOOL_VERSION } },
    });
    expectOk(initRes, "initialize");
    const rawSession = initRes.headers.get("mcp-session-id");
    if (rawSession !== null && !/^[\x21-\x7e]{1,1024}$/.test(rawSession)) {
      initRes.cancel();
      return fail("initialize returned an invalid Mcp-Session-Id header");
    }
    const init = await readRpcResponse(initRes, 1, maxBytes, "initialize");
    if (init.error !== undefined) return fail(`initialize error: ${rpcErrorMessage(init.error)}`);
    if (isRecord(init.result) && typeof init.result["protocolVersion"] === "string") {
      protocolVersion = untrusted(init.result["protocolVersion"], 40);
    }

    const sessionHeaders: Record<string, string> = { ...baseHeaders };
    if (rawSession) sessionHeaders["mcp-session-id"] = rawSession;
    if (protocolVersion && /^[\x21-\x7e]{1,40}$/.test(protocolVersion)) sessionHeaders["mcp-protocol-version"] = protocolVersion;

    // Best effort: some servers reject requests before the initialized notification; failures are non-fatal.
    try {
      const notifyRes = await post(sessionHeaders, { jsonrpc: "2.0", method: "notifications/initialized" });
      notifyRes.cancel();
    } catch (err: unknown) {
      if (controller.signal.aborted) throw err;
    }

    let cursor: string | undefined;
    for (let page = 0; ; page++) {
      if (page >= maxPages) return fail(`tools/list pagination exceeded ${maxPages} pages`, protocolVersion, tools);
      const id = 2 + page;
      const listRes = await post(sessionHeaders, {
        jsonrpc: "2.0",
        id,
        method: "tools/list",
        params: cursor !== undefined ? { cursor } : {},
      });
      expectOk(listRes, "tools/list");
      const list = await readRpcResponse(listRes, id, maxBytes, "tools/list");
      if (list.error !== undefined) return fail(`tools/list error: ${rpcErrorMessage(list.error)}`, protocolVersion, tools);
      if (!isRecord(list.result)) return fail("tools/list returned no result object", protocolVersion, tools);
      if (Array.isArray(list.result["tools"])) tools.push(...normalizeTools(list.result["tools"]));
      const next = list.result["nextCursor"];
      if (typeof next !== "string" || next === "") break;
      cursor = next;
    }
    return { server: serverName, transport: "http", tools, ...(protocolVersion ? { protocolVersion } : {}) };
  } catch (err: unknown) {
    if (controller.signal.aborted) return fail(`Timed out after ${effectiveTimeout}ms`, protocolVersion, tools);
    return fail(errorText(err), protocolVersion, tools);
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

// ---------------------------------------------------------------------------------------------
// stdio
// ---------------------------------------------------------------------------------------------

const activeChildren = new Set<ChildProcess>();
let cleanupInstalled = false;

/** Kills the child's whole process group (POSIX) / process tree (Windows) so grandchildren cannot linger. */
function killTree(child: ChildProcess): void {
  const pid = child.pid;
  if (pid === undefined) return;
  if (process.platform === "win32") {
    try {
      spawn("taskkill", ["/pid", String(pid), "/T", "/F"], { stdio: "ignore", windowsHide: true }).on("error", () => undefined);
    } catch {
      // fall back to killing the direct child
    }
    try {
      child.kill("SIGKILL");
    } catch {
      // already exited
    }
    return;
  }
  try {
    process.kill(-pid, "SIGKILL");
  } catch {
    try {
      child.kill("SIGKILL");
    } catch {
      // already exited
    }
  }
}

function installCleanupHandlers(): void {
  if (cleanupInstalled) return;
  cleanupInstalled = true;
  process.on("exit", () => {
    for (const c of activeChildren) killTree(c);
  });
  for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
    const handler = (): void => {
      for (const c of activeChildren) killTree(c);
      activeChildren.clear();
      if (process.listenerCount(sig) <= 1) {
        process.removeListener(sig, handler);
        process.kill(process.pid, sig);
      }
    };
    process.on(sig, handler);
  }
}

/**
 * Probes a local stdio MCP server via JSON-RPC 2.0 (`initialize` -> `notifications/initialized` ->
 * paginated `tools/list`) using newline-delimited framing, a strict timeout, a sanitized environment,
 * a total stdout byte cap, and process-group cleanup on every exit path.
 */
export function probeStdioServer(
  serverName: string,
  config: McpServerConfig,
  timeoutMs = 5000,
  securityOptions?: ProbeSecurityOptions
): Promise<ProbeResult> {
  return new Promise((resolve) => {
    const result = (error?: string, tools: McpToolDefinition[] = [], protocolVersion?: string): ProbeResult => ({
      server: serverName,
      transport: "stdio",
      tools,
      ...(protocolVersion ? { protocolVersion } : {}),
      ...(error !== undefined ? { error } : {}),
    });
    if (!config.command) {
      resolve(result("No stdio command configured"));
      return;
    }
    const args = config.args ?? [];
    if (hasNul(config.command) || args.some(hasNul)) {
      resolve(result("Refusing to spawn: command or arguments contain NUL bytes"));
      return;
    }

    const maxBytes = securityOptions?.maxBytes ?? DEFAULT_MAX_PROBE_BYTES;
    const maxPages = securityOptions?.maxToolPages ?? DEFAULT_MAX_TOOL_PAGES;
    const effectiveTimeout = Math.min(Math.max(1, Math.floor(timeoutMs)), MAX_PROBE_TIMEOUT_MS);
    const tools: McpToolDefinition[] = [];
    let protocolVersion: string | undefined;
    let settled = false;
    let child: ChildProcess;

    try {
      child = spawn(config.command, args, {
        stdio: ["pipe", "pipe", "pipe"],
        env: buildSanitizedEnv(config.env),
        detached: process.platform !== "win32",
        windowsHide: true,
        shell: false,
      });
    } catch (err: unknown) {
      resolve(result(`Failed to spawn server: ${errorText(err)}`));
      return;
    }
    installCleanupHandlers();
    activeChildren.add(child);

    const timer = setTimeout(() => finish(`Timed out after ${effectiveTimeout}ms`), effectiveTimeout);
    function finish(error?: string): void {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      killTree(child);
      activeChildren.delete(child);
      child.stdin?.destroy();
      child.stdout?.destroy();
      child.stderr?.destroy();
      child.unref();
      resolve(result(error, tools, protocolVersion));
    }

    const send = (msg: Record<string, unknown>): void => {
      if (settled || !child.stdin || child.stdin.destroyed || !child.stdin.writable) return;
      child.stdin.write(`${JSON.stringify(msg)}\n`);
    };
    let pendingListId = 0;
    let page = 0;
    const requestTools = (cursor?: string): void => {
      if (page >= maxPages) {
        finish(`tools/list pagination exceeded ${maxPages} pages`);
        return;
      }
      pendingListId = 2 + page;
      page++;
      send({ jsonrpc: "2.0", id: pendingListId, method: "tools/list", params: cursor !== undefined ? { cursor } : {} });
    };

    const handleMessage = (msg: unknown): void => {
      if (settled) return;
      if (Array.isArray(msg)) {
        for (const m of msg) handleMessage(m);
        return;
      }
      if (!isRecord(msg)) return;
      // Answer server->client requests like a minimal client so compliant servers keep going.
      if (typeof msg["method"] === "string") {
        if (msg["id"] !== undefined && msg["id"] !== null) {
          if (msg["method"] === "ping") send({ jsonrpc: "2.0", id: msg["id"], result: {} });
          else send({ jsonrpc: "2.0", id: msg["id"], error: { code: -32601, message: "Method not found" } });
        }
        return;
      }
      if (isResponseFor(msg, 1) && pendingListId === 0) {
        if (msg.error !== undefined) {
          finish(`initialize error: ${rpcErrorMessage(msg.error)}`);
          return;
        }
        if (isRecord(msg.result) && typeof msg.result["protocolVersion"] === "string") {
          protocolVersion = untrusted(msg.result["protocolVersion"], 40);
        }
        send({ jsonrpc: "2.0", method: "notifications/initialized" });
        requestTools();
        return;
      }
      if (pendingListId !== 0 && isResponseFor(msg, pendingListId)) {
        if (msg.error !== undefined) {
          finish(`tools/list error: ${rpcErrorMessage(msg.error)}`);
          return;
        }
        if (!isRecord(msg.result)) {
          finish("tools/list returned no result object");
          return;
        }
        if (Array.isArray(msg.result["tools"])) tools.push(...normalizeTools(msg.result["tools"]));
        const next = msg.result["nextCursor"];
        if (typeof next === "string" && next !== "") requestTools(next);
        else finish();
      }
    };

    const decoder = new StringDecoder("utf8");
    let buffer = "";
    let totalBytes = 0;
    child.stdout?.on("data", (chunk: Buffer) => {
      if (settled) return;
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        finish(`Stdio response exceeded max size limit (${maxBytes} bytes)`);
        return;
      }
      buffer += decoder.write(chunk);
      let nl = buffer.indexOf("\n");
      while (nl !== -1 && !settled) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (line.startsWith("{") || line.startsWith("[")) {
          let parsed: unknown;
          try {
            parsed = JSON.parse(line);
          } catch {
            parsed = undefined; // ignore non-JSON log lines printed to stdout
          }
          if (parsed !== undefined) handleMessage(parsed);
        }
        nl = buffer.indexOf("\n");
      }
    });
    child.stdout?.on("error", () => undefined);
    child.stderr?.on("error", () => undefined);
    child.stderr?.resume();
    child.stdin?.on("error", () => undefined);

    child.on("error", (err) => finish(`Failed to start server: ${errorText(err)}`));
    child.on("exit", (code, signal) => {
      if (!settled) finish(`Server exited early (${signal ? `signal ${signal}` : `code ${code ?? "null"}`})`);
    });

    send({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: PROBE_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: "mcp-audit", version: TOOL_VERSION } },
    });
  });
}
