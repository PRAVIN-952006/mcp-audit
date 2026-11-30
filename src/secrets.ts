import { identifierWords } from "./unicode.ts";

/** High-confidence credential formats. Shared by MCP002, `fix`, lockfile pinning, and evidence redaction. */
export const SECRET_VALUE_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "Anthropic API key", regex: /\bsk-ant-[A-Za-z0-9_-]{20,}/ },
  { label: "OpenAI API key", regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/ },
  { label: "GitHub token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/ },
  { label: "GitHub fine-grained PAT", regex: /\bgithub_pat_[A-Za-z0-9_]{22,}/ },
  { label: "GitLab token", regex: /\bglpat-[A-Za-z0-9_-]{20,}/ },
  { label: "AWS access key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "Slack token", regex: /\bxox[abeprs]-[A-Za-z0-9-]{10,}/ },
  { label: "Stripe live key", regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}/ },
  { label: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{35}/ },
  { label: "npm token", regex: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { label: "Hugging Face token", regex: /\bhf_[A-Za-z0-9]{30,}\b/ },
  { label: "Private key PEM", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/ },
  { label: "Bearer token", regex: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/i },
];

const PLACEHOLDER_CORE =
  String.raw`(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|<[^>]+>|%[A-Za-z_][A-Za-z0-9_]*%|YOUR[_-]?\S*|REPLACE[_-]?\S*|CHANGE[_-]?ME|TODO|x{3,}|\*{3,}|placeholder|example|redacted)`;
const PLACEHOLDER_REGEX = new RegExp(`^(?:(?:Bearer|Basic|Token|Bot)\\s+)?${PLACEHOLDER_CORE}$`, "i");

export function isPlaceholderValue(value: string): boolean {
  return PLACEHOLDER_REGEX.test(value.trim());
}

export function findSecretPattern(value: string): string | undefined {
  return SECRET_VALUE_PATTERNS.find((p) => p.regex.test(value))?.label;
}

const SENSITIVE_WORDS = new Set(["secret", "token", "password", "passwd", "passphrase", "credential", "credentials", "apikey", "auth", "authorization", "cookie", "pwd"]);
/** Matched inside concatenated names such as PGPASSWORD or MYSECRET; "token" only as a suffix (GITHUBTOKEN, not TOKENIZER). */
const SENSITIVE_SUBSTRINGS = ["password", "passwd", "secret", "apikey", "credential"];
const NON_SECRET_SUFFIXES = new Set([
  "url", "uri", "endpoint", "host", "hostname", "domain", "port", "path", "file", "dir", "directory", "type", "mode",
  "method", "provider", "scope", "scopes", "region", "enabled", "disabled", "header", "prefix", "name", "version",
  "timeout", "ttl", "expiry", "expires", "length", "size", "format", "strategy", "issuer", "audience", "algorithm",
]);

/** Token-based key heuristic: `OPENAI_KEY`, `x-api-key`, `DB_PASSWORD` yes; `AUTHOR`, `OAUTH_REDIRECT_URI`, `API_KEY_FILE` no. */
export function isSensitiveKeyName(key: string): boolean {
  const words = identifierWords(key);
  if (words.length === 0) return false;
  const last = words[words.length - 1]!;
  if (NON_SECRET_SUFFIXES.has(last)) return false;
  if (words.some((w) => SENSITIVE_WORDS.has(w) || SENSITIVE_SUBSTRINGS.some((sub) => w.includes(sub)) || (w.length > 5 && w.endsWith("token")))) return true;
  for (let i = 0; i + 1 < words.length; i++) {
    const pair = `${words[i]} ${words[i + 1]}`;
    if (pair === "api key" || pair === "private key" || pair === "access key" || pair === "session key") return true;
  }
  return last === "key" && words.length > 1;
}

function looksLikeNonSecretLiteral(value: string): boolean {
  if (/^(?:true|false|yes|no|on|off|null|none)$/i.test(value)) return true;
  if (/^(?:\/|~\/|\.{1,2}\/|[A-Za-z]:[\\/])/.test(value)) return true;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return !urlHasCredentials(value);
  return false;
}

/** Heuristic: a sensitive key with a long, literal (non-reference, non-path, non-URL) value. */
export function isHardcodedSensitiveValue(key: string, value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length < 12 || isPlaceholderValue(trimmed) || looksLikeNonSecretLiteral(trimmed)) return false;
  return isSensitiveKeyName(key);
}

const SENSITIVE_QUERY_KEYS = new Set([
  "api_key", "apikey", "api-key", "key", "token", "access_token", "auth", "auth_token", "authorization",
  "secret", "client_secret", "password", "pass", "pwd", "sig", "signature", "x-api-key",
]);

function parseUrl(raw: string): URL | undefined {
  try {
    return new URL(raw);
  } catch {
    return undefined;
  }
}

export function urlHasCredentials(raw: string): boolean {
  const u = parseUrl(raw);
  if (!u) return false;
  if (u.password && !isPlaceholderValue(decodeURIComponent(u.password))) return true;
  for (const [k, v] of u.searchParams) {
    if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) && v.length >= 8 && !isPlaceholderValue(v)) return true;
  }
  return false;
}

/** Describes the first credential embedded in a URL (userinfo password, secret query parameter, or known token). */
export function describeUrlSecret(raw: string): string | undefined {
  const u = parseUrl(raw);
  if (!u) return findSecretPattern(raw);
  if (u.password && !isPlaceholderValue(decodeURIComponent(u.password))) return "password in URL userinfo";
  for (const [k, v] of u.searchParams) {
    if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) && v.length >= 8 && !isPlaceholderValue(v)) {
      return `credential in URL query parameter "${k}"`;
    }
  }
  const label = findSecretPattern(raw);
  return label ? `${label} in URL` : undefined;
}

export function redactValue(val: string): string {
  if (val.length <= 10) return "***";
  return `${val.slice(0, 4)}***(len=${val.length})`;
}

const GLOBAL_SECRET_REGEXES = SECRET_VALUE_PATTERNS.map((p) => new RegExp(p.regex.source, p.regex.flags.includes("g") ? p.regex.flags : `${p.regex.flags}g`));

/** Redacts known token formats anywhere inside free text. */
export function redactKnownSecrets(text: string): string {
  let out = text;
  for (const re of GLOBAL_SECRET_REGEXES) {
    out = out.replace(re, (m) => redactValue(m));
  }
  return out;
}

/** Redacts URL userinfo passwords and secret-bearing query parameters while keeping the URL readable. */
export function redactUrl(raw: string): string {
  const u = parseUrl(raw);
  if (!u) return redactKnownSecrets(raw);
  let changed = false;
  if (u.password) {
    u.password = "***";
    changed = true;
  }
  for (const k of [...u.searchParams.keys()]) {
    if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase())) {
      u.searchParams.set(k, "***");
      changed = true;
    }
  }
  return redactKnownSecrets(changed ? u.toString() : raw);
}

function isSecretFlag(flag: string): boolean {
  if (!/^--?[A-Za-z]/.test(flag)) return false;
  return isSensitiveKeyName(flag);
}

export interface ArgSecret {
  index: number;
  label: string;
}

/** Finds hardcoded credentials in command-line arguments (known tokens, URL/DSN passwords, `--token VALUE`). */
export function findArgSecrets(args: readonly string[]): ArgSecret[] {
  const found: ArgSecret[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    const eq = arg.indexOf("=");
    const flagPart = eq > 0 ? arg.slice(0, eq) : "";
    const inlineValue = eq > 0 ? arg.slice(eq + 1) : "";
    const label = findSecretPattern(arg);
    if (label) {
      found.push({ index: i, label });
    } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(arg) && urlHasCredentials(arg)) {
      found.push({ index: i, label: describeUrlSecret(arg) ?? "credential in URL" });
    } else if (flagPart && isSecretFlag(flagPart) && inlineValue.length >= 8 && !isPlaceholderValue(inlineValue) && !looksLikeNonSecretLiteral(inlineValue)) {
      found.push({ index: i, label: `literal value for ${flagPart}` });
    } else if (i > 0 && isSecretFlag(args[i - 1]!) && !args[i - 1]!.includes("=") && !arg.startsWith("-") && arg.length >= 8 && !isPlaceholderValue(arg) && !looksLikeNonSecretLiteral(arg)) {
      found.push({ index: i, label: `literal value for ${args[i - 1]}` });
    }
  }
  return found;
}

/** Returns a copy of `args` with every detected credential redacted (used for evidence and lockfiles). */
export function redactArgs(args: readonly string[]): string[] {
  const secretIdx = new Map(findArgSecrets(args).map((s) => [s.index, s.label]));
  return args.map((arg, i) => {
    if (!secretIdx.has(i)) return redactKnownSecrets(arg);
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(arg)) return redactUrl(arg);
    const eq = arg.indexOf("=");
    if (eq > 0 && !findSecretPattern(arg.slice(0, eq))) return `${arg.slice(0, eq + 1)}***`;
    return redactKnownSecrets(arg) === arg ? "***" : redactKnownSecrets(arg);
  });
}
