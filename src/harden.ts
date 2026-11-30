import { isRecord, parseJsonText } from "./json.ts";
import { isCodeInjectionEnvKey, isSandboxBypassArg, isWildcardApproval, tlsDisableMatch } from "./policy.ts";
import { findSecretPattern, isHardcodedSensitiveValue, isPlaceholderValue } from "./secrets.ts";
import { escapeUntrustedText, stripInvisible } from "./unicode.ts";

export interface HardenChange {
  server: string;
  field: string;
  action: string;
}

export interface HardenResult {
  hardenedJson: string;
  changes: HardenChange[];
  /** True when the input was JSONC (comments / trailing commas); rewriting it would drop comments. */
  jsonc: boolean;
}

function envReference(key: string, forceUpper: boolean): string {
  const name =
    !forceUpper && /^[A-Za-z_][A-Za-z0-9_]*$/.test(key)
      ? key
      : key.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "SECRET";
  return /^[0-9]/.test(name) ? `_${name}` : name;
}

function baseCommand(cmd: unknown): string {
  if (typeof cmd !== "string") return "";
  const parts = cmd.trim().split(/[\\/]/);
  return (parts[parts.length - 1] ?? cmd).toLowerCase().replace(/\.(?:exe|cmd|bat)$/, "");
}

/**
 * Strips the hidden characters TOOL002 reports from every string value AND object key inside a JSON
 * value (iteratively, so hostile nesting cannot overflow the stack). Keys are renamed in place with
 * their original order preserved; a rename that would collide with an existing key is skipped.
 */
function stripDeep(node: unknown): number {
  let removed = 0;
  const stack: unknown[] = [node];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (Array.isArray(cur)) {
      for (let i = 0; i < cur.length; i++) {
        const v = cur[i];
        if (typeof v === "string") {
          const r = stripInvisible(v);
          if (r.removed > 0) {
            cur[i] = r.cleaned;
            removed += r.removed;
          }
        } else if (typeof v === "object" && v !== null) {
          stack.push(v);
        }
      }
      continue;
    }
    if (!isRecord(cur)) continue;
    const entries = Object.entries(cur);
    let renamed = false;
    const rebuilt: Array<[string, unknown]> = [];
    const taken = new Set(entries.map(([k]) => k));
    for (const [k, v] of entries) {
      let key = k;
      const rk = stripInvisible(k);
      if (rk.removed > 0 && !taken.has(rk.cleaned)) {
        taken.add(rk.cleaned);
        key = rk.cleaned;
        renamed = true;
        removed += rk.removed;
      }
      let value = v;
      if (typeof v === "string") {
        const r = stripInvisible(v);
        if (r.removed > 0) {
          value = r.cleaned;
          removed += r.removed;
        }
      } else if (typeof v === "object" && v !== null) {
        stack.push(v);
      }
      rebuilt.push([key, value]);
    }
    if (renamed) {
      for (const [k] of entries) delete cur[k];
    }
    for (const [k, v] of rebuilt) {
      if (renamed || cur[k] !== v) Object.defineProperty(cur, k, { value: v, enumerable: true, writable: true, configurable: true });
    }
  }
  return removed;
}

function hardenServerMap(servers: Record<string, unknown>, changes: HardenChange[], prefix: string): void {
  for (const [rawName, rawCfg] of Object.entries(servers)) {
    if (!isRecord(rawCfg)) continue;
    const cfg = rawCfg;
    const serverName = `${prefix}${rawName}`;
    const record = (field: string, action: string): void => {
      changes.push({ server: serverName, field, action });
    };

    // 1. Remove loader/interpreter injection overrides and TLS-disable switches; replace hardcoded secrets.
    if (isRecord(cfg["env"])) {
      const env = cfg["env"];
      for (const [k, v] of Object.entries(env)) {
        const value = typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : undefined;
        if (isCodeInjectionEnvKey(k)) {
          delete env[k];
          record(`env.${k}`, `Removed dangerous loader override ${k}`);
          continue;
        }
        if (value !== undefined && tlsDisableMatch(k, value)) {
          delete env[k];
          record(`env.${k}`, `Removed ${k}=${value.trim()} (restored TLS verification)`);
          continue;
        }
        if (typeof v !== "string") continue;
        const trimmed = v.trim();
        if (!trimmed || isPlaceholderValue(trimmed)) continue;
        if (findSecretPattern(trimmed) || isHardcodedSensitiveValue(k, trimmed)) {
          const ref = `\${${envReference(k, false)}}`;
          env[k] = ref;
          record(`env.${k}`, `Replaced hardcoded secret with environment reference ${ref}`);
        }
      }
    }

    // 2. Replace hardcoded secrets in HTTP headers (keeping the auth scheme, e.g. "Bearer ${X}").
    if (isRecord(cfg["headers"])) {
      const headers = cfg["headers"];
      for (const [k, v] of Object.entries(headers)) {
        if (typeof v !== "string") continue;
        const trimmed = v.trim();
        if (!trimmed || isPlaceholderValue(trimmed)) continue;
        if (findSecretPattern(trimmed) || isHardcodedSensitiveValue(k, trimmed)) {
          const ref = `\${${envReference(k, true)}}`;
          const scheme = /^(Bearer|Basic|Token|Bot)\s+/i.exec(trimmed)?.[1];
          headers[k] = scheme ? `${scheme} ${ref}` : ref;
          record(`headers.${k}`, `Replaced hardcoded header credential with ${ref}`);
        }
      }
    }

    // 3. Remove wildcard autoApprove entries.
    if (Array.isArray(cfg["autoApprove"])) {
      const list = cfg["autoApprove"] as unknown[];
      const filtered = list.filter((t) => !(typeof t === "string" && isWildcardApproval(t)));
      if (filtered.length !== list.length) {
        cfg["autoApprove"] = filtered;
        record("autoApprove", "Removed wildcard autoApprove entries");
      }
    }

    // 4. Strip sandbox-bypass CLI flags.
    if (Array.isArray(cfg["args"])) {
      const list = cfg["args"] as unknown[];
      const base = baseCommand(cfg["command"]);
      const filtered = list.filter((a) => !(typeof a === "string" && isSandboxBypassArg(a, base)));
      if (filtered.length !== list.length) {
        cfg["args"] = filtered;
        record("args", "Removed sandbox-bypass CLI flags");
      }
    }

    // 5. Strip invisible Unicode Tag / bidi / zero-width / variation-selector smuggling from inline tools.
    if (Array.isArray(cfg["tools"])) {
      for (const tool of cfg["tools"] as unknown[]) {
        if (!isRecord(tool)) continue;
        const originalName = typeof tool["name"] === "string" ? tool["name"] : "?";
        for (const key of ["name", "title", "description"] as const) {
          const val = tool[key];
          if (typeof val !== "string") continue;
          const { cleaned, removed } = stripInvisible(val);
          if (removed > 0) {
            tool[key] = cleaned;
            record(`tools.${originalName}.${key}`, `Stripped ${removed} invisible Unicode steganography character(s)`);
          }
        }
        for (const key of ["inputSchema", "outputSchema", "annotations"] as const) {
          const removed = stripDeep(tool[key]);
          if (removed > 0) {
            record(`tools.${originalName}.${key}`, `Stripped ${removed} invisible Unicode steganography character(s)`);
          }
        }
      }
    }
  }
}

interface TextStyle {
  indent: string | number;
  eol: string;
  trailingNewline: boolean;
  bom: boolean;
}

function detectStyle(raw: string): TextStyle {
  const bom = raw.charCodeAt(0) === 0xfeff;
  const eol = raw.includes("\r\n") ? "\r\n" : "\n";
  const indentMatch = /\n([ \t]+)"/.exec(raw);
  let indent: string | number = 2;
  if (indentMatch?.[1]) indent = indentMatch[1].includes("\t") ? "\t" : Math.min(indentMatch[1].length, 10);
  return { bom, eol, indent, trailingNewline: /\r?\n\s*$/.test(raw) };
}

/**
 * Auto-hardens an MCP config. The result is idempotent (hardening its own output yields no changes),
 * keeps unrelated keys and their order, and mirrors the input's indentation, line endings, BOM,
 * and trailing newline. When no change is needed the original text is returned byte-for-byte.
 */
export function hardenMcpJsonContent(rawText: string): HardenResult {
  const { value: parsed, jsonc } = parseJsonText(rawText, "MCP config");
  if (!isRecord(parsed)) {
    throw new Error("Expected a JSON object in MCP config");
  }
  const changes: HardenChange[] = [];
  if (isRecord(parsed["mcpServers"])) hardenServerMap(parsed["mcpServers"], changes, "");
  if (isRecord(parsed["servers"])) hardenServerMap(parsed["servers"], changes, "");
  if (isRecord(parsed["projects"])) {
    for (const [projPath, proj] of Object.entries(parsed["projects"])) {
      if (isRecord(proj) && isRecord(proj["mcpServers"])) hardenServerMap(proj["mcpServers"], changes, `${projPath}:`);
    }
  }
  if (changes.length === 0) {
    return { hardenedJson: rawText, changes, jsonc };
  }
  const style = detectStyle(rawText);
  let text = JSON.stringify(parsed, null, style.indent);
  if (style.eol !== "\n") text = text.replace(/\n/g, style.eol);
  if (style.trailingNewline) text += style.eol;
  if (style.bom) text = `\ufeff${text}`;
  return { hardenedJson: text, changes, jsonc };
}

/** Human-readable, terminal-safe rendering of a change record. */
export function describeChange(c: HardenChange): string {
  return `[FIX] server=${escapeUntrustedText(c.server)} (${escapeUntrustedText(c.field)}): ${escapeUntrustedText(c.action)}`;
}
