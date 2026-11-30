import * as fs from "node:fs";

/** Upper bound for any config, manifest, or lockfile read from disk (large ~/.claude.json files stay well below this). */
export const MAX_CONFIG_FILE_BYTES = 64 * 1024 * 1024;

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Prototype-free dictionary: keys such as `__proto__`, `constructor`, or `toString` behave as plain data. */
export function createDict<T>(): Record<string, T> {
  return Object.create(null) as Record<string, T>;
}

export function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/** Own-property lookup that never falls through to `Object.prototype`. */
export function getOwn<T>(obj: Record<string, T> | undefined, key: string): T | undefined {
  return obj !== undefined && hasOwn(obj, key) ? obj[key] : undefined;
}

function describeFsError(err: unknown, filePath: string): Error {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  if (code === "ENOENT") return new Error(`File not found: ${filePath}`);
  if (code === "EACCES" || code === "EPERM") return new Error(`Permission denied: ${filePath}`);
  if (code === "EISDIR") return new Error(`Expected a file but found a directory: ${filePath}`);
  if (err instanceof Error && /^(?:Not a regular file|File exceeds)/.test(err.message)) return err;
  return new Error(`Unable to read ${filePath}${code ? ` (${code})` : ""}`);
}

/**
 * Reads a UTF-8 text file with strict bounds: only regular files (no FIFOs, sockets, or devices such
 * as /dev/zero reached through a symlink), at most `maxBytes`, opened non-blocking.
 */
export function readTextFileBounded(filePath: string, maxBytes = MAX_CONFIG_FILE_BYTES): string {
  let fd: number | undefined;
  try {
    const pre = fs.statSync(filePath);
    if (!pre.isFile()) throw new Error(`Not a regular file: ${filePath}`);
    if (pre.size > maxBytes) throw new Error(`File exceeds ${maxBytes} byte limit: ${filePath}`);
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error(`Not a regular file: ${filePath}`);
    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(64 * 1024);
    let total = 0;
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) throw new Error(`File exceeds ${maxBytes} byte limit: ${filePath}`);
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return Buffer.concat(chunks).toString("utf8");
  } catch (err: unknown) {
    throw describeFsError(err, filePath);
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

/** Blanks `//` and `/* *\/` comments (outside strings) with spaces, preserving line/column positions. */
export function stripJsonComments(text: string): string {
  let out = "";
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const ch = text[i]!;
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (ch === "\\" && i + 1 < text.length) {
        out += text[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
    } else if (ch === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n" && text[i] !== "\r") {
        out += " ";
        i++;
      }
    } else if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
        out += text[i] === "\n" || text[i] === "\r" ? text[i] : " ";
        i++;
      }
      if (i < text.length) {
        out += "  ";
        i += 2;
      }
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

/** Removes trailing commas before `}` / `]` (outside strings). Expects comments to be stripped already. */
function stripTrailingCommas(text: string): string {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inString) {
      out += ch;
      if (ch === "\\") {
        out += text[i + 1] ?? "";
        i++;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j]!)) j++;
      if (text[j] === "}" || text[j] === "]") {
        out += " ";
        continue;
      }
    }
    out += ch;
  }
  return out;
}

function sanitizedSyntaxError(err: unknown, sourceLabel: string): Error {
  const msg = err instanceof Error ? err.message : "";
  const lineCol = /\(line (\d+) column (\d+)\)/.exec(msg);
  const pos = /at position (\d+)/.exec(msg);
  const where = lineCol ? ` (line ${lineCol[1]}, column ${lineCol[2]})` : pos ? ` (at position ${pos[1]})` : "";
  // V8 messages can quote a slice of the input (e.g. `"OPENAI_API"... is not valid JSON`), which would
  // leak file contents (for example a symlinked secret file) into CI logs. Never propagate them.
  return new Error(`Invalid JSON in ${sourceLabel}${where}`);
}

export interface ParsedJson {
  value: unknown;
  /** True when the text only parsed after removing comments / trailing commas (JSONC, e.g. VS Code mcp.json). */
  jsonc: boolean;
}

/** Strict JSON first; falls back to JSONC. A leading UTF-8 BOM is ignored. Errors never echo input text. */
export function parseJsonText(rawText: string, sourceLabel: string): ParsedJson {
  const text = rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText;
  try {
    return { value: JSON.parse(text) as unknown, jsonc: false };
  } catch (strictErr: unknown) {
    const relaxed = stripTrailingCommas(stripJsonComments(text));
    if (relaxed !== text) {
      try {
        return { value: JSON.parse(relaxed) as unknown, jsonc: true };
      } catch {
        // report the original strict-mode error position below
      }
    }
    throw sanitizedSyntaxError(strictErr, sourceLabel);
  }
}

interface CanonFrame {
  open: string;
  close: string;
  parts: string[];
  entries: Array<[string | undefined, unknown]>;
  index: number;
  pendingKey: string | undefined;
  ref: object;
}

/**
 * Deterministic canonical JSON (sorted keys, `undefined` members dropped) computed iteratively so
 * hostile, deeply nested schemas cannot overflow the call stack. For JSON-compatible values the output
 * is byte-identical to the v0.x recursive implementation, so existing lockfile hashes remain valid.
 */
export function canonicalJson(value: unknown): string {
  const primitive = (v: unknown): string => JSON.stringify(v) ?? "null";
  if (value === null || typeof value !== "object") return primitive(value);

  const active = new Set<object>();
  const makeFrame = (obj: object): CanonFrame => {
    if (active.has(obj)) throw new TypeError("canonicalJson: cyclic structure");
    active.add(obj);
    if (Array.isArray(obj)) {
      return { open: "[", close: "]", parts: [], entries: obj.map((v) => [undefined, v]), index: 0, pendingKey: undefined, ref: obj };
    }
    const rec = obj as Record<string, unknown>;
    const keys = Object.keys(rec).sort();
    const entries: Array<[string | undefined, unknown]> = [];
    for (const k of keys) if (rec[k] !== undefined) entries.push([k, rec[k]]);
    return { open: "{", close: "}", parts: [], entries, index: 0, pendingKey: undefined, ref: obj };
  };

  const stack: CanonFrame[] = [makeFrame(value)];
  let finished = "";
  while (stack.length > 0) {
    const frame = stack[stack.length - 1]!;
    if (frame.index >= frame.entries.length) {
      stack.pop();
      active.delete(frame.ref);
      const text = `${frame.open}${frame.parts.join(",")}${frame.close}`;
      const parent = stack[stack.length - 1];
      if (!parent) {
        finished = text;
        break;
      }
      parent.parts.push(parent.pendingKey !== undefined ? `${JSON.stringify(parent.pendingKey)}:${text}` : text);
      parent.pendingKey = undefined;
      continue;
    }
    const [key, child] = frame.entries[frame.index++]!;
    if (child !== null && typeof child === "object") {
      frame.pendingKey = key;
      stack.push(makeFrame(child));
    } else {
      const text = Array.isArray(frame.ref) ? (JSON.stringify(child) ?? "null") : primitive(child);
      frame.parts.push(key !== undefined ? `${JSON.stringify(key)}:${text}` : text);
    }
  }
  return finished;
}

const UNSAFE_JSON_CHARS =
  /[\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/gu;

/**
 * JSON.stringify plus `\uXXXX` escaping of C1 controls, bidi controls, and invisible characters.
 * The parsed value is identical, but printing the document cannot hijack a terminal or hide text.
 */
export function safeJsonStringify(value: unknown, indent: string | number = 2): string {
  return escapeUnsafeJsonChars(JSON.stringify(value, null, indent));
}

/** Applies the same `\\uXXXX` escaping to existing JSON text (such characters can only occur inside strings). */
export function escapeUnsafeJsonChars(jsonText: string): string {
  return jsonText.replace(UNSAFE_JSON_CHARS, (ch) =>
    Array.from({ length: ch.length }, (_, i) => `\\u${ch.charCodeAt(i).toString(16).padStart(4, "0")}`).join("")
  );
}
