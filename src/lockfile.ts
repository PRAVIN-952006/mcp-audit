import * as crypto from "node:crypto";
import { canonicalJson, createDict, getOwn, hasOwn, isRecord } from "./json.ts";
import { redactArgs, redactUrl } from "./secrets.ts";
import type {
  Finding,
  Lockfile,
  LockfileServerPin,
  LockfileToolPin,
  McpServerConfig,
  McpToolDefinition,
  ParsedMcpSource,
  RuleMetadata,
} from "./types.ts";
import { escapeUntrustedText } from "./unicode.ts";

export { canonicalJson };

export const RUGPULL_RULES: RuleMetadata[] = [
  {
    id: "RUG001",
    severity: "CRITICAL",
    category: "rug-pull",
    title: "Tool schema or description mutated since pin (rug-pull)",
    summary: "SHA-256 hash of a tool's name/description/inputSchema differs from the pinned lockfile.",
  },
  {
    id: "RUG002",
    severity: "HIGH",
    category: "rug-pull",
    title: "Unpinned new tool added to server",
    summary: "A server now exposes a tool that was not present when the lockfile was created.",
  },
  {
    id: "RUG003",
    severity: "HIGH",
    category: "rug-pull",
    title: "Server command, arguments, or URL changed since pin",
    summary: "The execution command, arguments, or endpoint URL of a pinned server has drifted.",
  },
  {
    id: "RUG004",
    severity: "MEDIUM",
    category: "rug-pull",
    title: "Previously pinned server or tool was removed",
    summary: "A server or tool recorded in the lockfile is no longer present.",
  },
];

export const LOCKFILE_SCHEMA_VERSION = "1.0";

export function sha256Hex(text: string): string {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

export function hashTool(tool: McpToolDefinition): string {
  // `title` / `outputSchema` (MCP 2025-06-18) are only part of the hash when present, so pins
  // created by earlier versions for tools without them stay valid.
  return sha256Hex(
    canonicalJson({
      name: tool.name,
      title: tool.title,
      description: tool.description ?? "",
      inputSchema: tool.inputSchema ?? null,
      outputSchema: tool.outputSchema,
      annotations: tool.annotations ?? null,
    })
  );
}

export function hashServerConfig(cfg: McpServerConfig): string {
  // Only env/header key NAMES are hashed, and credentials inside args/URL are redacted first,
  // so a committed lockfile never contains (or allows brute-forcing) secret values.
  return sha256Hex(
    canonicalJson({
      command: cfg.command ?? null,
      args: cfg.args ? redactArgs(cfg.args) : [],
      url: cfg.url !== undefined ? redactUrl(cfg.url) : null,
      transport: cfg.transport ?? null,
      envKeys: cfg.env ? Object.keys(cfg.env).sort() : [],
      headerKeys: cfg.headers ? Object.keys(cfg.headers).sort() : [],
    })
  );
}

function sortedDict<T>(dict: Record<string, T>): Record<string, T> {
  const out = createDict<T>();
  for (const k of Object.keys(dict).sort()) out[k] = dict[k]!;
  return out;
}

export function buildLockfile(sources: ParsedMcpSource[], toolVersion: string): Lockfile {
  const servers = createDict<LockfileServerPin>();

  const ensureServer = (name: string, cfg?: McpServerConfig): LockfileServerPin => {
    const existing = getOwn(servers, name);
    if (existing) return existing;
    const pin: LockfileServerPin = {
      configSha256: cfg ? hashServerConfig(cfg) : sha256Hex("{}"),
      envKeys: cfg?.env ? Object.keys(cfg.env).sort() : [],
      tools: createDict<LockfileToolPin>(),
    };
    if (cfg?.command !== undefined) pin.command = cfg.command;
    if (cfg?.args !== undefined) pin.args = redactArgs(cfg.args);
    if (cfg?.url !== undefined) pin.url = redactUrl(cfg.url);
    servers[name] = pin;
    return pin;
  };

  const pinTools = (pin: LockfileServerPin, tools: McpToolDefinition[]): void => {
    for (const t of tools) {
      pin.tools[t.name] = { sha256: hashTool(t), descriptionLength: t.description?.length ?? 0 };
    }
  };

  for (const src of sources) {
    for (const [name, cfg] of Object.entries(src.servers)) {
      const pin = ensureServer(name, cfg);
      if (cfg.tools) pinTools(pin, cfg.tools);
    }
    for (const group of src.standaloneTools) {
      pinTools(ensureServer(group.server), group.tools);
    }
  }

  // Sorted keys keep re-pinned lockfiles stable in Git diffs regardless of config ordering.
  const sorted = createDict<LockfileServerPin>();
  for (const name of Object.keys(servers).sort()) {
    const pin = servers[name]!;
    sorted[name] = { ...pin, tools: sortedDict(pin.tools) };
  }

  return {
    schemaVersion: LOCKFILE_SCHEMA_VERSION,
    generatedAt: new Date().toISOString(),
    toolVersion,
    servers: sorted,
  };
}

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * Validates an untrusted, parsed lockfile and returns a normalized copy built from prototype-free
 * maps. Anything structurally unexpected throws: verification must fail closed, never pass silently.
 */
export function validateLockfile(raw: unknown, lockfilePath = "lockfile"): Lockfile {
  const fail = (why: string): never => {
    throw new Error(`Malformed lockfile ${lockfilePath}: ${why}`);
  };
  if (!isRecord(raw)) return fail("expected a JSON object");
  if (raw["schemaVersion"] !== LOCKFILE_SCHEMA_VERSION) {
    return fail(`unsupported schemaVersion ${JSON.stringify(raw["schemaVersion"] ?? null)} (expected "${LOCKFILE_SCHEMA_VERSION}")`);
  }
  const rawServers = raw["servers"];
  if (!isRecord(rawServers)) return fail(`"servers" must be an object`);

  const servers = createDict<LockfileServerPin>();
  for (const name of Object.keys(rawServers)) {
    const shown = escapeUntrustedText(name);
    const s = rawServers[name];
    if (!isRecord(s)) return fail(`server "${shown}" must be an object`);
    const configSha256 = s["configSha256"];
    if (typeof configSha256 !== "string" || !HEX64.test(configSha256)) {
      return fail(`server "${shown}" has an invalid configSha256`);
    }
    const rawTools = s["tools"] ?? {};
    if (!isRecord(rawTools)) return fail(`server "${shown}" field "tools" must be an object`);
    const tools = createDict<LockfileToolPin>();
    for (const toolName of Object.keys(rawTools)) {
      const t = rawTools[toolName];
      const toolShown = escapeUntrustedText(toolName);
      if (!isRecord(t) || typeof t["sha256"] !== "string" || !HEX64.test(t["sha256"])) {
        return fail(`tool "${toolShown}" on server "${shown}" has an invalid sha256`);
      }
      const len = t["descriptionLength"];
      if (len !== undefined && (typeof len !== "number" || !Number.isInteger(len) || len < 0)) {
        return fail(`tool "${toolShown}" on server "${shown}" has an invalid descriptionLength`);
      }
      tools[toolName] = { sha256: t["sha256"], descriptionLength: typeof len === "number" ? len : 0 };
    }
    const envKeys = Array.isArray(s["envKeys"]) ? s["envKeys"].filter((k): k is string => typeof k === "string") : [];
    const pin: LockfileServerPin = { configSha256, envKeys, tools };
    if (typeof s["command"] === "string") pin.command = s["command"];
    if (Array.isArray(s["args"])) pin.args = s["args"].filter((a): a is string => typeof a === "string");
    if (typeof s["url"] === "string") pin.url = s["url"];
    servers[name] = pin;
  }

  return {
    schemaVersion: LOCKFILE_SCHEMA_VERSION,
    generatedAt: typeof raw["generatedAt"] === "string" ? raw["generatedAt"] : "",
    toolVersion: typeof raw["toolVersion"] === "string" ? raw["toolVersion"] : "",
    servers,
  };
}

export function verifyAgainstLockfile(
  sources: ParsedMcpSource[],
  lockfile: Lockfile,
  lockfilePath: string
): Finding[] {
  const expected = validateLockfile(lockfile, lockfilePath);
  const findings: Finding[] = [];
  const current = buildLockfile(sources, expected.toolVersion);

  for (const [serverName, currPin] of Object.entries(current.servers)) {
    const srv = escapeUntrustedText(serverName);
    const expectedPin = getOwn(expected.servers, serverName);
    if (!expectedPin) {
      findings.push({
        ruleId: "RUG002",
        severity: "HIGH",
        category: "rug-pull",
        title: `Unpinned new MCP server "${srv}"`,
        message: `Server "${srv}" is not present in lockfile ${lockfilePath}.`,
        source: lockfilePath,
        server: serverName,
        evidence: `new server "${srv}" (config=${currPin.configSha256.slice(0, 12)})`,
        remediation: `Audit the new server and regenerate the lockfile with "mcp-audit pin" if approved.`,
      });
      continue;
    }

    if (currPin.configSha256 !== expectedPin.configSha256) {
      findings.push({
        ruleId: "RUG003",
        severity: "HIGH",
        category: "rug-pull",
        title: `Server configuration drifted for "${srv}"`,
        message: `Command, arguments, URL, transport, or env/header keys for server "${srv}" changed since lockfile pin.`,
        source: lockfilePath,
        server: serverName,
        evidence: `expected=${expectedPin.configSha256.slice(0, 12)} actual=${currPin.configSha256.slice(0, 12)}`,
        remediation: `Diff the MCP config change and re-pin only after verifying the new command or endpoint.`,
      });
    }

    for (const [toolName, currTool] of Object.entries(currPin.tools)) {
      const toolShown = escapeUntrustedText(toolName);
      const expectedTool = getOwn(expectedPin.tools, toolName);
      if (!expectedTool) {
        findings.push({
          ruleId: "RUG002",
          severity: "HIGH",
          category: "rug-pull",
          title: `Unpinned new tool "${toolShown}" on "${srv}"`,
          message: `Tool "${toolShown}" appeared on server "${srv}" after the lockfile was pinned.`,
          source: lockfilePath,
          server: serverName,
          tool: toolName,
          evidence: `new tool hash=${currTool.sha256.slice(0, 12)}`,
          remediation: `Inspect the new tool schema for poisoning before re-pinning.`,
        });
      } else if (currTool.sha256 !== expectedTool.sha256) {
        findings.push({
          ruleId: "RUG001",
          severity: "CRITICAL",
          category: "rug-pull",
          title: `Rug-pull mutation detected on tool "${toolShown}"`,
          message: `Tool "${toolShown}" on server "${srv}" changed its description or inputSchema hash after pinning (len ${expectedTool.descriptionLength} -> ${currTool.descriptionLength}).`,
          source: lockfilePath,
          server: serverName,
          tool: toolName,
          evidence: `expected=${expectedTool.sha256.slice(0, 12)} actual=${currTool.sha256.slice(0, 12)}`,
          remediation: `Block execution immediately and inspect the diff for silently injected instructions.`,
        });
      }
    }

    for (const oldTool of Object.keys(expectedPin.tools)) {
      if (!hasOwn(currPin.tools, oldTool)) {
        const toolShown = escapeUntrustedText(oldTool);
        findings.push({
          ruleId: "RUG004",
          severity: "MEDIUM",
          category: "rug-pull",
          title: `Pinned tool "${toolShown}" removed from "${srv}"`,
          message: `Tool "${toolShown}" was in the lockfile for "${srv}" but is no longer exposed.`,
          source: lockfilePath,
          server: serverName,
          tool: oldTool,
          remediation: `Confirm the tool removal was intentional and update the lockfile.`,
        });
      }
    }
  }

  for (const oldServer of Object.keys(expected.servers)) {
    if (!hasOwn(current.servers, oldServer)) {
      const srv = escapeUntrustedText(oldServer);
      findings.push({
        ruleId: "RUG004",
        severity: "MEDIUM",
        category: "rug-pull",
        title: `Pinned server "${srv}" removed`,
        message: `Server "${srv}" was in ${lockfilePath} but is no longer present in the scanned configs.`,
        source: lockfilePath,
        server: oldServer,
        remediation: `Update the lockfile with "mcp-audit pin" if removal was intentional.`,
      });
    }
  }

  return findings;
}
