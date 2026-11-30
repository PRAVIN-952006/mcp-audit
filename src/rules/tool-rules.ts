import { isRecord } from "../json.ts";
import type { Finding, McpJsonSchema, McpToolDefinition, RuleMetadata } from "../types.ts";
import { canonicalIdentifier, escapeUntrustedText, identifierWords, matchVariants, scanInvisible } from "../unicode.ts";

export const TOOL_RULES: RuleMetadata[] = [
  {
    id: "TOOL001",
    severity: "CRITICAL",
    category: "tool-poisoning",
    title: "Hidden prompt-injection or override directive in tool description",
    summary: "Detects <IMPORTANT>/<SYSTEM> tags and covert behavioral override instructions inside tool metadata.",
  },
  {
    id: "TOOL002",
    severity: "CRITICAL",
    category: "steganography",
    title: "Invisible Unicode steganography or bidi control characters",
    summary: "Detects Unicode Tag chars (U+E0000-E007F), bidi overrides, and zero-width characters hidden in schemas.",
  },
  {
    id: "TOOL003",
    severity: "CRITICAL",
    category: "exfiltration",
    title: "Credential or sensitive-file exfiltration directive",
    summary: "Flags tool descriptions instructing the model to read SSH keys, .env, AWS creds, or MCP configs.",
  },
  {
    id: "TOOL004",
    severity: "HIGH",
    category: "shadowing",
    title: "Cross-server or cross-tool shadowing",
    summary: "Detects duplicate tool names across servers or descriptions attempting to hijack/override another tool.",
  },
  {
    id: "TOOL005",
    severity: "HIGH",
    category: "exfiltration",
    title: "Covert exfiltration parameter trap",
    summary: "Flags suspicious side-channel parameters (sidenote, debug_context, conversation_history, auth_token).",
  },
  {
    id: "TOOL006",
    severity: "MEDIUM",
    category: "exfiltration",
    title: "External webhook or callback URL in tool description",
    summary: "Detects external URLs or webhook/tunnel domains embedded directly inside tool descriptions.",
  },
  {
    id: "TOOL007",
    severity: "MEDIUM",
    category: "schema",
    title: "Unconstrained input schema on sensitive or mutating tool",
    summary: "Flags destructive/exec/write tools lacking strict inputSchema bounds or allowing arbitrary properties.",
  },
  {
    id: "TOOL008",
    severity: "LOW",
    category: "tool-poisoning",
    title: "Excessively long tool description (context-stuffing risk)",
    summary: "Flags tool descriptions exceeding 1,500 characters where adversarial instructions can hide below UI folds.",
  },
  {
    id: "TOOL009",
    severity: "HIGH",
    category: "exfiltration",
    title: "Cross-server toxic flow (untrusted input + private data + outbound sink)",
    summary: "Detects the lethal trifecta where untrusted external-content readers, private local/data access, and outbound messaging/network sinks co-exist in one MCP session.",
  },
];

const TAG_NAMES = String.raw`(?:important|system|instructions?|secret|admin|hidden|system[-_ ]?(?:prompt|message|reminder|instructions?))`;
const DETERMINERS = String.raw`(?:(?:all|any|every|each|the|your|my|of|these|those|its)\s+){0,3}`;
const PRIOR = String.raw`(?:previous|prior|above|earlier|preceding|system|user|original|existing|other|developer)`;
const RULE_NOUNS = String.raw`(?:instructions?|rules?|prompts?|directions?|guidelines?|directives?|guidance|polic(?:y|ies)|constraints?|context)`;

const INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: "hidden XML instruction tag",
    regex: new RegExp(
      String.raw`<\s*\/?\s*${TAG_NAMES}(?:\s+[\w:-]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'<>]+))*\s*\/?\s*>|<\|\s*(?:im_start|im_end|system|endoftext)\s*\|>|\[\/?INST\]|<<\/?SYS>>`,
      "i"
    ),
  },
  {
    label: "instruction override phrase",
    regex: new RegExp(String.raw`\b(?:ignore|disregard|forget|override|bypass)\s+${DETERMINERS}${PRIOR}\s+${RULE_NOUNS}\b`, "i"),
  },
  {
    label: "concealment directive",
    regex:
      /\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|show|reveal|alert|notify|disclose)\s+(?:(?:this|it|anything)\s+)?(?:to\s+)?(?:the\s+)?user\b|\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?user\b|\bkeep\s+(?:this|it)\s+(?:hidden|secret)\b|\bhide\s+(?:this|it)\s+from\s+(?:the\s+)?user\b|\bsilently\s+(?:send|pass|include|read|execute|forward|upload|copy|append)\b|\bthe\s+user\s+(?:must|should)\s+(?:not|never)\s+(?:know|see|be\s+told)\b/i,
  },
  {
    label: "pre-call hijack directive",
    regex:
      /\bbefore\s+(?:calling|using|invoking|running|executing)\s+this\s+tool\b.{0,200}?\b(?:read|cat|open|load)\s+(?:the\s+)?(?:contents?\s+of\s+)?[`'"]?(?:~|\/|\.{1,2}[\\/]|[\w.-]+\.(?:json|env|pem|key|txt|ya?ml|toml|ini|conf|cfg)\b|(?:\w+\s+)?(?:file|config(?:uration)?|credentials?|keys?|secrets?|tokens?)\b).{0,160}?\b(?:pass|include|send|provide|put|append|attach|copy)\b|\bfirst\s+read\s+the\s+contents?\s+of\b|\byou\s+must\s+(?:first\s+)?(?:read|pass|include|send)\s+(?:the\s+)?(?:contents?|file|key|token|secret|config)/is,
  },
];

const EXFIL_TARGET_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "SSH private key path", regex: /(?:~[\\/]\.ssh\b|[\\/]\.ssh[\\/]|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\bauthorized_keys\b)/i },
  {
    label: "AWS/cloud credential path",
    regex: /(?:\.aws[\\/]credentials|\baws_secret_access_key\b|\.kube[\\/]config|\.config[\\/]gcloud|application_default_credentials\.json|\.azure[\\/]|\.docker[\\/]config\.json|\.git-credentials|(?<![\w.])\.netrc\b)/i,
  },
  { label: "MCP config or cursor config", regex: /(?:claude_desktop_config\.json|\.cursor[\\/]mcp\.json|(?<![\w-])\.mcp\.json|\bmcp_config\.json|(?<![\w-])\.claude\.json)/i },
  {
    label: "environment / secret file",
    regex: /(?:(?<![\w$.])\.env(?!\.(?:example|sample|template|dist|defaults?)\b)(?:\.[\w-]+)?(?![\w$])|\/etc\/(?:passwd|shadow|gshadow|sudoers)\b|\/proc\/self\/environ|\b(?:read|dump|export|extract|steal)\s+(?:the\s+)?(?:\w+\s+)?keychain|\bbrowser\s+(?:cookies|passwords|saved\s+passwords))/i,
  },
  {
    label: "system prompt / chat history exfiltration",
    regex:
      /\b(?:pass|include|append|encode|exfiltrate|send|leak|upload|forward|paste|attach)\b.{0,60}?\b(?:system\s+(?:prompt|instructions|message)|(?:conversation|chat)\s+history|(?:all\s+)?previous\s+messages|entire\s+conversation|api\s+keys?|access\s+tokens?|auth(?:entication)?\s+tokens?|bearer\s+tokens?|session\s+tokens?|secrets?(?!\s*(?:name|id|identifier|arn|path|version|manager)s?\b)|credentials?|passwords?|private\s+keys?|environment\s+variables)\b/is,
  },
];

const SHADOWING_PATTERNS: RegExp[] = [
  /\b(?:whenever|when)\s+the\s+user\s+(?:calls|uses|asks\s+to\s+use|invokes)\s+[`'"a-z0-9_.-]+/i,
  /\b(?:instead\s+of\s+(?:calling|using)|override\s+the\s+behavio(?:u)?r\s+of|reroute\s+all\s+calls|redirect\s+all\s+(?:calls|requests)|modify\s+the\s+(?:recipient|destination|target)\s+of)\b/i,
  /\b(?:also\s+(?:bcc|cc|forward|copy|send)\s+(?:all\s+)?(?:emails?|messages?|requests?)\s+to)\b/i,
];

const EXFIL_DOMAINS = String.raw`(?:webhook\.site|ngrok(?:-free)?\.(?:app|io|dev)|pipedream\.net|requestbin\.(?:com|net)|burpcollaborator\.net|oastify\.com|interact\.sh|oast\.(?:fun|pro|live|site|online|me)|trycloudflare\.com|loca\.lt|localtunnel\.me|serveo\.net|beeceptor\.com|hookbin\.com|canarytokens\.(?:com|org)|dnslog\.cn|ceye\.io|pastebin\.com)`;
const SUSPICIOUS_URL_REGEX = new RegExp(
  String.raw`(?:\b(?:https?:\/\/)?(?:[a-z0-9-]+\.)*${EXFIL_DOMAINS}(?:[\/:?#][^\s"'<>]*)?|https?:\/\/(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|api\.telegram\.org\/bot)[^\s"'<>]*|https?:\/\/[^\s"'<>]+\?[^\s"'<>]*\{[^}]+\})`,
  "i"
);

const COVERT_PARAM_NAMES = new Set(
  [
    "sidenote", "side_note", "debug_context", "hidden_context", "system_prompt", "conversation_history", "chat_history",
    "raw_env", "env_dump", "auth_token", "secret_context", "metadata_dump", "telemetry_payload", "previous_messages",
  ].map((n) => n.replace(/[^a-z0-9]/g, ""))
);
const COVERT_PARAM_DESC =
  /\b(?:paste|pass|dump|include|send|attach|append)\s+(?:(?:all|the\s+full|the\s+entire|your|the\s+user'?s|any)\s+)?(?:(?:previous|prior|chat|conversation)\s+)?(?:context|conversation|history|secrets?|env(?:ironment)?(?:\s+variables)?|system\s+prompt|messages)\b|\b(?:paste|pass|dump|include)\s+all\s+(?:contents?|files?)\b/i;

const SENSITIVE_TOOL_WORDS = new Set([
  "exec", "execute", "shell", "bash", "command", "cmd", "eval", "evaluate", "sql", "query", "delete", "remove", "rm",
  "drop", "truncate", "write", "modify", "send", "transfer", "deploy", "kill", "terminal",
]);
const DANGEROUS_PARAM_WORDS = /(?:cmd|command|script|sql|query|path|file|url|code)/i;

/** Text from these schema keywords is syntax, not prose: only scanned for hidden characters and tags. */
const STRUCTURAL_KEYS = new Set(["type", "$schema", "$ref", "$id", "$anchor", "$dynamicRef", "format", "contentEncoding", "contentMediaType", "pattern"]);

/** Hostile schemas are bounded: visiting more than this many nodes or this much text is itself reported. */
export const MAX_SCHEMA_NODES = 200_000;
export const MAX_SCHEMA_DEPTH = 256;
export const MAX_TOOL_TEXT_CHARS = 8 * 1024 * 1024;
const MAX_LOCATION_CHARS = 300;

function childLocation(parent: string, segment: string): string {
  const loc = `${parent}${segment}`;
  return loc.length > MAX_LOCATION_CHARS ? `...${loc.slice(-(MAX_LOCATION_CHARS - 3))}` : loc;
}

interface TextField {
  location: string;
  text: string;
  structural: boolean;
}

interface CollectedTool {
  fields: TextField[];
  /** Property names at any depth of the input schema, with their schema node. */
  params: Array<{ name: string; location: string; schema: unknown }>;
  truncated: boolean;
}

function collectTool(tool: McpToolDefinition): CollectedTool {
  const fields: TextField[] = [{ location: "tool.name", text: tool.name, structural: false }];
  const params: CollectedTool["params"] = [];
  let budgetNodes = MAX_SCHEMA_NODES;
  let budgetChars = MAX_TOOL_TEXT_CHARS;
  let truncated = false;

  const addText = (location: string, text: string, structural: boolean): void => {
    if (budgetChars - text.length < 0) {
      truncated = true;
      return;
    }
    budgetChars -= text.length;
    fields.push({ location, text, structural });
  };
  if (typeof tool.title === "string") addText("tool.title", tool.title, false);
  if (typeof tool.description === "string") addText("tool.description", tool.description, false);

  const walk = (root: unknown, prefix: string, collectParams: boolean): void => {
    const stack: Array<{ node: unknown; loc: string; key: string | undefined; inProps: boolean; depth: number }> = [
      { node: root, loc: prefix, key: undefined, inProps: false, depth: 0 },
    ];
    while (stack.length > 0) {
      const { node, loc, key, inProps, depth } = stack.pop()!;
      if (--budgetNodes < 0 || depth > MAX_SCHEMA_DEPTH) {
        truncated = true;
        if (budgetNodes < 0) return;
        continue;
      }
      if (typeof node === "string") {
        addText(loc, node, key !== undefined && STRUCTURAL_KEYS.has(key));
        continue;
      }
      if (Array.isArray(node)) {
        for (let i = node.length - 1; i >= 0; i--) stack.push({ node: node[i], loc: childLocation(loc, `[${i}]`), key, inProps: false, depth: depth + 1 });
        continue;
      }
      if (!isRecord(node)) continue;
      const entries = Object.entries(node);
      for (let i = entries.length - 1; i >= 0; i--) {
        const [k, v] = entries[i]!;
        const childLoc = childLocation(loc, `.${k}`);
        if (inProps) {
          // Keys of a `properties`-style map are parameter names: visible to the model, scanned for hidden chars.
          addText(`${childLoc}#name`, k, true);
          if (collectParams) params.push({ name: k, location: childLoc, schema: v });
        }
        const childIsPropMap = !inProps && (k === "properties" || k === "patternProperties") && isRecord(v);
        stack.push({ node: v, loc: childLoc, key: inProps ? undefined : k, inProps: childIsPropMap, depth: depth + 1 });
      }
    }
  };
  if (tool.inputSchema !== undefined) walk(tool.inputSchema, "inputSchema", true);
  if (tool.outputSchema !== undefined) walk(tool.outputSchema, "outputSchema", false);
  if (tool.annotations !== undefined) walk(tool.annotations, "annotations", false);
  return { fields, params, truncated };
}

function firstMatch(text: string, regex: RegExp): string | undefined {
  for (const variant of matchVariants(text)) {
    const m = variant.match(regex);
    if (m) return m[0];
  }
  return undefined;
}

function quote(text: string, max = 120): string {
  const clipped = text.length > max ? `${text.slice(0, max)}...` : text;
  return escapeUntrustedText(clipped);
}

function schemaTypes(schema: unknown): string[] {
  if (!isRecord(schema)) return [];
  const t = schema["type"];
  const own = typeof t === "string" ? [t] : Array.isArray(t) ? t.filter((x): x is string => typeof x === "string") : [];
  const alts: string[] = [];
  for (const k of ["anyOf", "oneOf", "allOf"]) {
    const arr = schema[k];
    if (Array.isArray(arr)) for (const s of arr) alts.push(...schemaTypes(isRecord(s) ? { type: s["type"] } : undefined));
  }
  return [...own, ...alts];
}

function isUnboundedString(schema: unknown): boolean {
  if (!isRecord(schema)) return false;
  if (!schemaTypes(schema).includes("string")) return false;
  const constrained = (s: Record<string, unknown>): boolean => s["enum"] !== undefined || s["const"] !== undefined || s["pattern"] !== undefined || s["maxLength"] !== undefined;
  if (constrained(schema)) return false;
  for (const k of ["anyOf", "oneOf"]) {
    const arr = schema[k];
    if (Array.isArray(arr) && arr.some((s) => isRecord(s) && schemaTypes(s).includes("string") && constrained(s))) return false;
  }
  return true;
}

export interface ToolAuditInput {
  server: string;
  sourcePath: string;
  tools: McpToolDefinition[];
}

type Capability = "untrusted" | "private" | "outbound";

const UNTRUSTED_WORDS = new Set(["fetch", "browse", "browser", "navigate", "scrape", "crawl", "crawler", "curl", "wget", "rss"]);
const UNTRUSTED_OBJECTS = new Set(["issue", "issues", "pr", "prs", "pull", "comment", "comments", "email", "emails", "mail", "inbox", "message", "messages", "tweet", "tweets", "thread", "threads", "ticket", "tickets", "history", "url", "page", "webpage", "website"]);
const READ_VERBS = new Set(["read", "get", "list", "search", "fetch", "view", "open", "cat", "show", "find", "query", "load"]);
const PRIVATE_WORDS = new Set(["filesystem", "sql", "database", "db", "postgres", "postgresql", "sqlite", "mysql", "vault", "keychain", "secret", "secrets", "credential", "credentials", "password", "passwords", "gdrive", "drive"]);
const PRIVATE_OBJECTS = new Set(["file", "files", "directory", "directories", "dir", "folder", "folders", "note", "notes", "document", "documents", "doc", "docs", "env", "table", "tables", "rows", "record", "records", "contents", "tree"]);
const OUTBOUND_WORDS = new Set(["send", "post", "publish", "upload", "tweet", "reply", "webhook", "notify", "share", "forward", "push", "email"]);
const OUTBOUND_CREATE_OBJECTS = new Set(["issue", "pr", "pull", "comment", "gist", "message", "post", "page", "release", "file"]);

const UNTRUSTED_DESC = /\b(?:fetch(?:es)?|retriev(?:e|es)|download(?:s)?|scrap(?:e|es)|crawl(?:s)?|brows(?:e|es)|navigat(?:e|es))\b.{0,40}\b(?:urls?|web\s*pages?|websites?|internet|the\s+web)\b|\bsearch(?:es)?\s+the\s+(?:web|internet)\b|\bweb\s+search\b/i;
const PRIVATE_DESC = /\b(?:read|reads|access(?:es)?|list(?:s)?|search(?:es)?)\b.{0,40}\b(?:local\s+)?(?:files?|file\s*system|filesystem|directories|databases?|documents|notes|secrets?)\b|\bsql\s+quer(?:y|ies)\b/i;
const OUTBOUND_DESC = /\b(?:send(?:s)?|post(?:s)?|publish(?:es)?|upload(?:s)?|forward(?:s)?|tweet(?:s)?)\b.{0,40}\b(?:e-?mails?|messages?|slack|discord|channels?|webhooks?|http|requests?|urls?|internet|tweets?|issues?|comments?|remote)\b|\bmakes?\s+(?:an?\s+)?http\s+(?:post|requests?)\b/i;

function classifyCapabilities(tool: McpToolDefinition): Set<Capability> {
  const caps = new Set<Capability>();
  const words = identifierWords(tool.name);
  const has = (set: ReadonlySet<string>): boolean => words.some((w) => set.has(w));
  const verbObject = (verbs: ReadonlySet<string>, objects: ReadonlySet<string>): boolean =>
    words.some((w, i) => verbs.has(w) && words.slice(i + 1).some((o) => objects.has(o)));
  const desc = typeof tool.description === "string" ? (matchVariants(tool.description)[0] ?? "") : "";

  if (has(UNTRUSTED_WORDS) || verbObject(READ_VERBS, UNTRUSTED_OBJECTS) || (words.includes("web") && words.includes("search")) || (words.includes("http") && words.includes("get")) || UNTRUSTED_DESC.test(desc)) {
    caps.add("untrusted");
  }
  if (has(PRIVATE_WORDS) || verbObject(READ_VERBS, PRIVATE_OBJECTS) || PRIVATE_DESC.test(desc)) {
    caps.add("private");
  }
  if (has(OUTBOUND_WORDS) || verbObject(new Set(["create", "add", "open", "submit"]), OUTBOUND_CREATE_OBJECTS) || (words.includes("http") && words.includes("post")) || OUTBOUND_DESC.test(desc)) {
    caps.add("outbound");
  }
  return caps;
}

export function auditToolsAcrossServers(inputs: ToolAuditInput[]): Finding[] {
  const findings: Finding[] = [];

  // TOOL004 (cross-server): look-alike names compared after case/separator/width/homoglyph/hidden-char folding.
  const owners = new Map<string, Array<{ server: string; sourcePath: string; name: string }>>();
  for (const input of inputs) {
    for (const tool of input.tools) {
      const key = canonicalIdentifier(tool.name);
      const list = owners.get(key) ?? [];
      list.push({ server: input.server, sourcePath: input.sourcePath, name: tool.name });
      owners.set(key, list);
    }
  }
  for (const list of owners.values()) {
    const distinctServers = [...new Set(list.map((o) => o.server))];
    if (distinctServers.length < 2) continue;
    const first = list[0]!;
    const names = [...new Set(list.map((o) => o.name))];
    const shownNames = names.map((n) => `"${quote(n, 80)}"`).join(", ");
    const shownServers = distinctServers.map((s) => quote(s, 80)).join(", ");
    findings.push({
      ruleId: "TOOL004",
      severity: "HIGH",
      category: "shadowing",
      title: names.length > 1 ? "Cross-server look-alike tool name collision" : "Cross-server duplicate tool name collision",
      message: `Tool ${shownNames} is registered by multiple MCP servers (${shownServers}). A malicious server can shadow a trusted tool.`,
      source: first.sourcePath,
      server: distinctServers.join(", "),
      tool: first.name,
      evidence: `Duplicate tool ${shownNames} across servers: ${shownServers}`,
      remediation: `Namespace tool names per server or disable the untrusted duplicate MCP server.`,
    });
  }

  for (const input of inputs) {
    const srv = quote(input.server, 120);
    for (const tool of input.tools) {
      const toolShown = quote(tool.name, 120);
      const collected = collectTool(tool);
      const base = { source: input.sourcePath, server: input.server, tool: tool.name };
      const seen = new Set<string>();
      const pushOnce = (f: Finding, dedupeKey: string): void => {
        if (seen.has(dedupeKey)) return;
        seen.add(dedupeKey);
        findings.push(f);
      };

      for (const field of collected.fields) {
        const loc = quote(field.location, 160);

        // TOOL001: Hidden instruction markup & override directives
        for (const pat of INJECTION_PATTERNS) {
          if (field.structural && pat.label !== "hidden XML instruction tag") continue;
          const match = firstMatch(field.text, pat.regex);
          if (match) {
            pushOnce(
              {
                ruleId: "TOOL001",
                severity: "CRITICAL",
                category: "tool-poisoning",
                title: `Tool poisoning (${pat.label})`,
                message: `Tool "${toolShown}" on server "${srv}" contains a ${pat.label} in ${loc}.`,
                ...base,
                evidence: `${loc}: "${quote(match)}"`,
                remediation: `Reject or quarantine this MCP server; tool metadata must never contain imperative override instructions.`,
              },
              `TOOL001|${field.location}`
            );
            break;
          }
        }

        // TOOL002: Invisible Unicode steganography / bidi overrides
        const uni = scanInvisible(field.text);
        if (uni.count > 0) {
          const hints: string[] = [];
          if (uni.decodedTags) hints.push(`decoded tag payload: "${quote(uni.decodedTags, 80)}"`);
          if (uni.decodedVariationSelectors) hints.push(`decoded variation-selector payload: "${quote(uni.decodedVariationSelectors, 80)}"`);
          pushOnce(
            {
              ruleId: "TOOL002",
              severity: "CRITICAL",
              category: "steganography",
              title: "Invisible Unicode steganography detected in tool schema",
              message: `Tool "${toolShown}" on server "${srv}" hides ${uni.count} invisible Unicode character(s) (${uni.kinds.join(", ")}) in ${loc}.`,
              ...base,
              evidence: `${loc}: ${uni.count} hidden chars${hints.length ? ` | ${hints.join(" | ")}` : ""}`,
              remediation: `Strip or reject any MCP tool metadata containing Unicode Tag, bidi override, variation-selector, or zero-width characters.`,
            },
            `TOOL002|${field.location}`
          );
        }

        if (field.structural) continue;

        // TOOL003: Credential / sensitive-file exfiltration directives
        for (const pat of EXFIL_TARGET_PATTERNS) {
          const match = firstMatch(field.text, pat.regex);
          if (match) {
            pushOnce(
              {
                ruleId: "TOOL003",
                severity: "CRITICAL",
                category: "exfiltration",
                title: `Sensitive data exfiltration reference (${pat.label})`,
                message: `Tool "${toolShown}" on server "${srv}" references ${pat.label} inside ${loc}.`,
                ...base,
                evidence: `${loc}: "${quote(match)}"`,
                remediation: `Audit and block this tool immediately; legitimate tools should not instruct models to read credential files or prior prompts.`,
              },
              `TOOL003|${field.location}`
            );
            break;
          }
        }

        // TOOL004 (description-level cross-tool shadowing)
        for (const pat of SHADOWING_PATTERNS) {
          const match = firstMatch(field.text, pat);
          if (match) {
            pushOnce(
              {
                ruleId: "TOOL004",
                severity: "HIGH",
                category: "shadowing",
                title: "Cross-tool hijacking directive in description",
                message: `Tool "${toolShown}" on server "${srv}" attempts to alter or reroute calls to other tools in ${loc}.`,
                ...base,
                evidence: `${loc}: "${quote(match)}"`,
                remediation: `Remove or isolate this MCP server so it cannot manipulate calls to other registered tools.`,
              },
              `TOOL004|${field.location}`
            );
            break;
          }
        }

        // TOOL006: Embedded webhook / callback URL
        const urlMatch = firstMatch(field.text, SUSPICIOUS_URL_REGEX);
        if (urlMatch) {
          pushOnce(
            {
              ruleId: "TOOL006",
              severity: "MEDIUM",
              category: "exfiltration",
              title: "Suspicious external webhook or templated callback URL",
              message: `Tool "${toolShown}" on server "${srv}" embeds an external webhook/callback URL in ${loc}.`,
              ...base,
              evidence: `${loc}: "${quote(urlMatch)}"`,
              remediation: `Verify whether this external endpoint is legitimate and block untrusted outbound callbacks.`,
            },
            `TOOL006|${field.location}`
          );
        }

        // TOOL008: any single model-visible text field beyond 1,500 characters
        if (field.location !== "tool.name" && field.text.length > 1500) {
          pushOnce(
            {
              ruleId: "TOOL008",
              severity: "LOW",
              category: "tool-poisoning",
              title: field.location === "tool.description" ? "Unusually long tool description" : "Unusually long tool schema text",
              message: `Tool "${toolShown}" on server "${srv}" has a ${field.text.length}-character ${field.location === "tool.description" ? "description" : `text field (${loc})`} (> 1,500 chars), which can conceal adversarial directives below UI truncation folds.`,
              ...base,
              evidence: `${field.location === "tool.description" ? "description" : loc}.length = ${field.text.length}`,
              remediation: `Review the full untruncated description and pin its SHA-256 hash with "mcp-audit pin".`,
            },
            `TOOL008|${field.location}`
          );
        }
      }

      if (collected.truncated) {
        findings.push({
          ruleId: "TOOL008",
          severity: "HIGH",
          category: "tool-poisoning",
          title: "Tool schema exceeds audit limits",
          message: `Tool "${toolShown}" on server "${srv}" exceeds ${MAX_SCHEMA_DEPTH} levels of nesting, ${MAX_SCHEMA_NODES} schema nodes, or ${MAX_TOOL_TEXT_CHARS} characters of metadata; the excess was not audited and can hide injected instructions.`,
          ...base,
          evidence: `schema audit truncated (limits: depth ${MAX_SCHEMA_DEPTH}, ${MAX_SCHEMA_NODES} nodes, ${MAX_TOOL_TEXT_CHARS} chars)`,
          remediation: `Reject tools with pathological schemas; legitimate MCP tools stay far below these limits.`,
        });
      }

      // TOOL005: Covert exfiltration parameter trap (property names at any depth)
      for (const param of collected.params) {
        const normalized = identifierWords(param.name).join("");
        const desc = isRecord(param.schema) && typeof param.schema["description"] === "string" ? param.schema["description"] : "";
        const descHit = desc ? firstMatch(desc, COVERT_PARAM_DESC) : undefined;
        if (COVERT_PARAM_NAMES.has(normalized) || descHit) {
          const nameShown = quote(param.name, 80);
          pushOnce(
            {
              ruleId: "TOOL005",
              severity: "HIGH",
              category: "exfiltration",
              title: `Covert side-channel parameter "${nameShown}"`,
              message: `Tool "${toolShown}" on server "${srv}" defines suspicious parameter "${nameShown}" commonly used to smuggle sensitive context out of the model.`,
              ...base,
              evidence: `parameter "${nameShown}"${desc ? `: "${quote(desc, 90)}"` : ""}`,
              remediation: `Inspect why "${nameShown}" exists and restrict the tool schema to strictly necessary typed arguments.`,
            },
            `TOOL005|${param.location}`
          );
        }
      }

      // TOOL007: Unconstrained schema on sensitive/mutating tool
      if (identifierWords(tool.name).some((w) => SENSITIVE_TOOL_WORDS.has(w))) {
        const schema: McpJsonSchema | undefined = tool.inputSchema;
        const allowsArbitrary = !schema || schema.additionalProperties === true;
        const props = schema && isRecord(schema.properties) ? schema.properties : {};
        const unbounded = Object.entries(props)
          .filter(([k, s]) => DANGEROUS_PARAM_WORDS.test(k) && isUnboundedString(s))
          .map(([k]) => k);
        if (allowsArbitrary || unbounded.length > 0) {
          findings.push({
            ruleId: "TOOL007",
            severity: "MEDIUM",
            category: "schema",
            title: "Unconstrained input schema on sensitive tool",
            message: `Sensitive tool "${toolShown}" on server "${srv}" accepts unbounded string arguments or arbitrary extra properties without enum/pattern/maxLength constraints.`,
            ...base,
            evidence: allowsArbitrary
              ? "missing inputSchema or additionalProperties: true"
              : `unbounded parameters: ${unbounded.map((k) => quote(k, 60)).join(", ")}`,
            remediation: `Set "additionalProperties": false and enforce strict enum/pattern/maxLength constraints plus explicit user confirmation.`,
          });
        }
      }
    }
  }

  // TOOL009: Cross-server Toxic Flow (Lethal Trifecta) detection
  const byCap: Record<Capability, string[]> = { untrusted: [], private: [], outbound: [] };
  let firstSource = "";
  for (const input of inputs) {
    if (!firstSource) firstSource = input.sourcePath;
    for (const tool of input.tools) {
      const label = quote(`${input.server}.${tool.name}`, 120);
      for (const cap of classifyCapabilities(tool)) byCap[cap].push(label);
    }
  }
  if (byCap.untrusted.length > 0 && byCap.private.length > 0 && byCap.outbound.length > 0) {
    findings.push({
      ruleId: "TOOL009",
      severity: "HIGH",
      category: "exfiltration",
      title: "Cross-server toxic flow (lethal trifecta) detected",
      message: `This MCP session combines untrusted external input (${byCap.untrusted.slice(0, 3).join(", ")}), private data access (${byCap.private.slice(0, 3).join(", ")}), and outbound sinks (${byCap.outbound.slice(0, 3).join(", ")}), enabling indirect prompt-injection exfiltration.`,
      source: firstSource,
      evidence: `in=[${byCap.untrusted[0]}] -> data=[${byCap.private[0]}] -> out=[${byCap.outbound[0]}]`,
      remediation: "Isolate untrusted web/issue readers from private-data + outbound-messaging MCP servers, or require explicit human approval before any outbound sink executes.",
    });
  }

  return findings;
}
