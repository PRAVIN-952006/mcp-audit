/**
 * Single source of truth for security-relevant environment keys and CLI flags, shared by the
 * static rules (MCP001/MCP006/MCP008), the auto-hardener (`fix`), and the live prober.
 */

/**
 * Loader / interpreter injection variables. MCP006 reports these and `fix` removes them.
 * Matching is case-insensitive because Windows environment names are case-insensitive.
 */
export const CODE_INJECTION_ENV_KEYS: ReadonlySet<string> = new Set([
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "DYLD_FALLBACK_LIBRARY_PATH",
  "NODE_OPTIONS",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "PYTHONHOME",
  "PYTHONINSPECT",
  "BASH_ENV",
  "ENV",
  "RUBYOPT",
  "RUBYLIB",
  "PERL5OPT",
  "PERL5LIB",
  "JAVA_TOOL_OPTIONS",
  "_JAVA_OPTIONS",
  "GIT_SSH_COMMAND",
  "IFS",
]);

/** Environment switches that disable TLS certificate verification when set to the given values. */
export const TLS_DISABLE_ENV: ReadonlyArray<{ key: string; disabled: (v: string) => boolean }> = [
  { key: "NODE_TLS_REJECT_UNAUTHORIZED", disabled: (v) => v.trim() === "0" },
  { key: "PYTHONHTTPSVERIFY", disabled: (v) => v.trim() === "0" },
  { key: "GIT_SSL_NO_VERIFY", disabled: (v) => /^(?:1|true|yes)$/i.test(v.trim()) },
];

/**
 * Package-registry redirection. When an ephemeral runner (npx/uvx/...) is pointed at another
 * registry or config file, an exact version pin no longer guarantees which code runs.
 */
const REGISTRY_ENV_PATTERNS: ReadonlyArray<RegExp> = [
  /^npm_config_(?:@[^:]+:)?registry$/i,
  /^npm_config_(?:userconfig|globalconfig)$/i,
  /^yarn_npm_registry_server$/i,
  /^bun_config_registry$/i,
  /^uv_(?:index|default_index|index_url|extra_index_url|find_links)$/i,
  /^pip_(?:index_url|extra_index_url|find_links)$/i,
];

export function isRegistryOverrideEnvKey(key: string): boolean {
  return REGISTRY_ENV_PATTERNS.some((re) => re.test(key));
}

export function isCodeInjectionEnvKey(key: string): boolean {
  return CODE_INJECTION_ENV_KEYS.has(key.toUpperCase());
}

export function tlsDisableMatch(key: string, value: string): boolean {
  const upper = key.toUpperCase();
  return TLS_DISABLE_ENV.some((t) => t.key === upper && t.disabled(value));
}

/**
 * Keys a probed child process must never receive from the scanned config, even though some are
 * legitimate in production (proxies, CA bundles): the prober owns its own network/TLS posture.
 */
export const PROBE_BLOCKED_ENV_KEYS: ReadonlySet<string> = new Set([
  ...CODE_INJECTION_ENV_KEYS,
  "PATH",
  "NODE_TLS_REJECT_UNAUTHORIZED",
  "NODE_EXTRA_CA_CERTS",
  "NPM_CONFIG_USERCONFIG",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
]);

/** Sandbox / approval bypass flags reported by MCP008 and stripped by `fix`. */
export const SANDBOX_BYPASS_FLAGS: ReadonlySet<string> = new Set([
  "--allow-all",
  "--dangerously-skip-permissions",
  "--dangerously-bypass-approvals-and-sandbox",
  "--no-sandbox",
  "--yolo",
]);

/** `deno run -A` is shorthand for `--allow-all`. */
export function isSandboxBypassArg(arg: string, commandBase: string): boolean {
  if (SANDBOX_BYPASS_FLAGS.has(arg)) return true;
  return (commandBase === "deno" || commandBase === "deno.exe") && arg === "-A";
}

export function isWildcardApproval(entry: string): boolean {
  const v = entry.trim().toLowerCase();
  return v === "*" || v === "all" || v === "**";
}
