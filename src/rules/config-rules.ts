import * as path from "node:path";
import {
  isCodeInjectionEnvKey,
  isRegistryOverrideEnvKey,
  isSandboxBypassArg,
  isWildcardApproval,
  tlsDisableMatch,
} from "../policy.ts";
import {
  describeUrlSecret,
  findArgSecrets,
  findSecretPattern,
  isHardcodedSensitiveValue,
  isPlaceholderValue,
  redactArgs,
  redactKnownSecrets,
  redactUrl,
  redactValue,
} from "../secrets.ts";
import type { Finding, McpServerConfig, RuleMetadata } from "../types.ts";
import { escapeUntrustedText } from "../unicode.ts";

export const CONFIG_RULES: RuleMetadata[] = [
  {
    id: "MCP001",
    severity: "HIGH",
    category: "supply-chain",
    title: "Unpinned ephemeral package runner",
    summary: "Flags npx/uvx/bunx/pnpx/dlx invocations without an exact pinned package version.",
  },
  {
    id: "MCP002",
    severity: "CRITICAL",
    category: "secrets",
    title: "Hardcoded credential or API token in config",
    summary: "Detects live API keys, tokens, PEM blocks, or literal secrets in env or HTTP headers.",
  },
  {
    id: "MCP003",
    severity: "HIGH",
    category: "transport",
    title: "Insecure remote MCP transport",
    summary: "Flags unencrypted http:// remote endpoints or wildcard 0.0.0.0 exposure.",
  },
  {
    id: "MCP004",
    severity: "HIGH",
    category: "privilege",
    title: "Shell wrapper or piped remote execution",
    summary: "Detects sh/bash/cmd/powershell -c wrappers and curl|sh patterns in server commands.",
  },
  {
    id: "MCP005",
    severity: "HIGH",
    category: "privilege",
    title: "Over-privileged filesystem or credential path scope",
    summary: "Flags server arguments granting access to /, ~, /etc, ~/.ssh, ~/.aws, ~/.gnupg, or ~/.kube.",
  },
  {
    id: "MCP006",
    severity: "MEDIUM",
    category: "privilege",
    title: "Dangerous runtime environment override",
    summary: "Flags LD_PRELOAD, DYLD_INSERT_LIBRARIES, NODE_OPTIONS, or disabled TLS verification.",
  },
  {
    id: "MCP007",
    severity: "MEDIUM",
    category: "supply-chain",
    title: "Untrusted temporary or relative executable path",
    summary: "Detects server binaries invoked from /tmp, /var/tmp, or relative paths.",
  },
  {
    id: "MCP008",
    severity: "LOW",
    category: "privilege",
    title: "Broad auto-approve or sandbox bypass flag",
    summary: "Flags wildcard autoApprove rules or --dangerously-skip-permissions / --allow-all flags.",
  },
];

const SHELL_BINARIES = new Set(["sh", "bash", "zsh", "fish", "dash", "ksh", "ash", "csh", "tcsh", "cmd", "powershell", "pwsh"]);
/** Launchers that run another program given as a later argument. */
const PASSTHROUGH_LAUNCHERS = new Set(["env", "sudo", "doas", "nohup", "nice", "time", "command"]);
const LAUNCHER_VALUE_FLAGS: Record<string, ReadonlySet<string>> = {
  env: new Set(["-u", "--unset", "-C", "--chdir", "-S", "--split-string"]),
  sudo: new Set(["-u", "--user", "-g", "--group", "-C", "-D", "--chdir", "-h", "--host", "-p", "--prompt", "-r", "-t"]),
  doas: new Set(["-u", "-C"]),
  nice: new Set(["-n", "--adjustment"]),
};

interface RunnerSpec {
  /** Flags whose following argument is itself a package spec that must be pinned. */
  packageFlags: ReadonlySet<string>;
  /** Flags that take a (non-package) value. */
  valueFlags: ReadonlySet<string>;
  /** Flags that redirect package resolution to another registry/index. */
  registryFlags: ReadonlySet<string>;
  /** When true, the first positional is a command name rather than a package if a package flag was used. */
  positionalIsCommandWhenPackageFlag: boolean;
}

const NPX_SPEC: RunnerSpec = {
  packageFlags: new Set(["-p", "--package"]),
  valueFlags: new Set(["-c", "--call", "--cache", "--userconfig", "--prefix", "--node-options", "-w", "--workspace"]),
  registryFlags: new Set(["--registry"]),
  positionalIsCommandWhenPackageFlag: true,
};
const UVX_SPEC: RunnerSpec = {
  packageFlags: new Set(["--from", "--with", "-w"]),
  valueFlags: new Set([
    "-p", "--python", "--with-editable", "--with-requirements", "-c", "--constraint", "--constraints", "--override",
    "--overrides", "--refresh-package", "--reinstall-package", "-P", "--upgrade-package", "--color", "--cache-dir",
    "--config-file", "--directory", "--project", "--index-strategy", "--keyring-provider", "--resolution",
    "--prerelease", "--exclude-newer", "--link-mode", "--python-preference", "--env-file", "--allow-insecure-host",
  ]),
  registryFlags: new Set(["--index", "--default-index", "-i", "--index-url", "--extra-index-url", "-f", "--find-links"]),
  positionalIsCommandWhenPackageFlag: true,
};
const BUNX_SPEC: RunnerSpec = {
  packageFlags: new Set(["-p", "--package"]),
  valueFlags: new Set(["--cwd", "--config", "-c"]),
  registryFlags: new Set(["--registry"]),
  positionalIsCommandWhenPackageFlag: true,
};

const SEMVER_EXACT = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PEP440_EXACT = /^\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[0-9A-Za-z.]+)?$/;
const GIT_COMMIT = /^[0-9a-f]{40}$/i;

/** Exact version pins only: `pkg@1.2.3`, `@scope/pkg@1.2.3-rc.1`, `pkg==1.2.3`, or a 40-hex git commit. */
export function isPinnedPackage(spec: string): boolean {
  const s = spec.trim();
  const eqIdx = s.indexOf("==");
  if (eqIdx > 0) return PEP440_EXACT.test(s.slice(eqIdx + 2));
  const atIdx = s.lastIndexOf("@");
  if (atIdx <= 0) return false;
  const version = s.slice(atIdx + 1);
  if (/^(?:git\+|https?:|ssh:|github:)/i.test(s)) return GIT_COMMIT.test(version);
  if (s.startsWith("npm:") || s.startsWith("jsr:")) return SEMVER_EXACT.test(version);
  return SEMVER_EXACT.test(version);
}

function baseCommand(cmd: string): string {
  const parts = cmd.trim().split(/[\\/]/);
  return (parts[parts.length - 1] ?? cmd).toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, "");
}

interface EffectiveCommand {
  base: string;
  raw: string;
  args: string[];
}

/** Unwraps `env VAR=1 npx ...`, `sudo -u x bash -c ...`, `nohup node ...` to the program actually run. */
function effectiveCommand(cmd: string, args: readonly string[]): EffectiveCommand {
  let raw = cmd;
  let base = baseCommand(cmd);
  let rest = [...args];
  for (let depth = 0; depth < 4 && PASSTHROUGH_LAUNCHERS.has(base); depth++) {
    const valueFlags = LAUNCHER_VALUE_FLAGS[base] ?? new Set<string>();
    let i = 0;
    while (i < rest.length) {
      const a = rest[i]!;
      if (a === "--") {
        i++;
        break;
      }
      if (base === "env" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) {
        i++;
        continue;
      }
      if (a.startsWith("-")) {
        i += valueFlags.has(a) ? 2 : 1;
        continue;
      }
      if (base === "nice" && /^-?\d+$/.test(a)) {
        i++;
        continue;
      }
      break;
    }
    if (i >= rest.length) break;
    raw = rest[i]!;
    base = baseCommand(raw);
    rest = rest.slice(i + 1);
  }
  return { base, raw, args: rest };
}

interface RunnerInvocation {
  runner: string;
  spec: RunnerSpec;
  args: string[];
}

function detectRunner(eff: EffectiveCommand): RunnerInvocation | undefined {
  const { base, args } = eff;
  if (base === "npx" || base === "pnpx") return { runner: base, spec: NPX_SPEC, args };
  if (base === "bunx") return { runner: base, spec: BUNX_SPEC, args };
  if (base === "uvx") return { runner: base, spec: UVX_SPEC, args };
  const sub = args[0];
  const sub2 = args[1];
  if (base === "pnpm" && sub === "dlx") return { runner: "pnpm dlx", spec: NPX_SPEC, args: args.slice(1) };
  if (base === "yarn" && sub === "dlx") return { runner: "yarn dlx", spec: NPX_SPEC, args: args.slice(1) };
  if (base === "npm" && (sub === "exec" || sub === "x")) return { runner: `npm ${sub}`, spec: NPX_SPEC, args: args.slice(1) };
  if (base === "bun" && sub === "x") return { runner: "bun x", spec: BUNX_SPEC, args: args.slice(1) };
  if (base === "uv" && sub === "tool" && sub2 === "run") return { runner: "uv tool run", spec: UVX_SPEC, args: args.slice(2) };
  if (base === "pipx" && sub === "run") return { runner: "pipx run", spec: UVX_SPEC, args: args.slice(1) };
  return undefined;
}

interface RunnerAnalysis {
  unpinned: string[];
  registryOverrides: string[];
}

function analyzeRunner(inv: RunnerInvocation): RunnerAnalysis {
  const { spec, args } = inv;
  const unpinned: string[] = [];
  const registryOverrides: string[] = [];
  let sawPackageFlag = false;
  let positionalChecked = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") {
      const pkg = args[i + 1];
      if (pkg && !positionalChecked && !(sawPackageFlag && spec.positionalIsCommandWhenPackageFlag)) {
        if (!isPinnedPackage(pkg)) unpinned.push(pkg);
      }
      break;
    }
    if (a.startsWith("-")) {
      const eq = a.indexOf("=");
      const flag = eq > 0 ? a.slice(0, eq) : a;
      const inline = eq > 0 ? a.slice(eq + 1) : undefined;
      const value = inline ?? args[i + 1];
      const consumesNext = inline === undefined && (spec.packageFlags.has(flag) || spec.valueFlags.has(flag) || spec.registryFlags.has(flag));
      if (spec.packageFlags.has(flag) && value !== undefined) {
        sawPackageFlag = true;
        if (!isPinnedPackage(value)) unpinned.push(value);
      } else if (spec.registryFlags.has(flag) && value !== undefined) {
        registryOverrides.push(`${flag} ${value}`);
      }
      if (consumesNext) i++;
      continue;
    }
    if (positionalChecked) break;
    positionalChecked = true;
    if (sawPackageFlag && spec.positionalIsCommandWhenPackageFlag) break;
    if (!isPinnedPackage(a)) unpinned.push(a);
    break;
  }
  return { unpinned, registryOverrides };
}

interface SensitivePathPattern {
  label: string;
  regex: RegExp;
}

const SENSITIVE_PATH_PATTERNS: SensitivePathPattern[] = [
  { label: "filesystem root (/)", regex: /^(?:\/|[A-Za-z]:[\\/]?)$/ },
  {
    label: "home directory (~ or $HOME)",
    regex: /^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\/root|\/Users\/[^/]+|\/home\/[^/]+|[A-Za-z]:[\\/]Users[\\/][^\\/]+)[\\/]?$/i,
  },
  { label: "all user home directories", regex: /^(?:\/home|\/Users|[A-Za-z]:[\\/]Users)[\\/]?$/i },
  { label: "SSH keys (~/.ssh)", regex: /(?:^|[\\/])\.ssh(?:[\\/]|$)/ },
  { label: "AWS credentials (~/.aws)", regex: /(?:^|[\\/])\.aws(?:[\\/]|$)/ },
  { label: "GnuPG keyring (~/.gnupg)", regex: /(?:^|[\\/])\.gnupg(?:[\\/]|$)/ },
  { label: "Kubernetes config (~/.kube)", regex: /(?:^|[\\/])\.kube(?:[\\/]|$)/ },
  { label: "cloud CLI credentials (gcloud/azure/docker)", regex: /(?:^|[\\/])(?:\.config[\\/]gcloud|\.azure|\.docker)(?:[\\/]|$)/ },
  { label: "credential file (.netrc/.git-credentials)", regex: /(?:^|[\\/])(?:\.netrc|\.git-credentials)$/ },
  { label: "system /etc directory", regex: /^\/etc\/?$/ },
  { label: "system credential store (/etc)", regex: /^\/etc\/(?:shadow|gshadow|sudoers(?:\.d)?|ssh|ssl\/private)(?:\/|$)/ },
  { label: "container runtime socket", regex: /(?:^|[\\/])(?:docker|containerd|podman)\.sock$/ },
];

function normalizePathArg(candidate: string): string {
  if (candidate.startsWith("/")) {
    const norm = path.posix.normalize(candidate);
    return norm.length > 1 ? norm.replace(/\/+$/, "") : norm;
  }
  if (candidate.startsWith("~/")) {
    const norm = path.posix.normalize(candidate.slice(1));
    return norm === "/" ? "~" : `~${norm.replace(/\/+$/, "")}`;
  }
  return candidate;
}

/** Candidate path strings carried by an argument: the arg itself, `--flag=VALUE`, and docker-style `SRC:DST` mounts. */
function pathCandidates(arg: string): string[] {
  const out = [arg];
  const eq = arg.indexOf("=");
  if (arg.startsWith("-") && eq > 0) out.push(arg.slice(eq + 1));
  for (const c of [...out]) {
    const m = /^((?:[A-Za-z]:)?[^:]+):[^:]+(?::(?:ro|rw|z|Z|ro,z|rw,z))?$/.exec(c);
    if (m && m[1] && (m[1].startsWith("/") || m[1].startsWith("~"))) out.push(m[1]);
  }
  return out.map(normalizePathArg);
}

function matchSensitivePath(arg: string): SensitivePathPattern | undefined {
  for (const cand of pathCandidates(arg)) {
    const hit = SENSITIVE_PATH_PATTERNS.find((p) => p.regex.test(cand));
    if (hit) return hit;
  }
  return undefined;
}

const UNTRUSTED_EXEC_PATH = /^(?:\/tmp\/|\/var\/tmp\/|\/private\/(?:var\/)?tmp\/|\/dev\/shm\/|\/var\/folders\/|\$\{?TMPDIR\}?[\\/]|%TE?MP%[\\/]|[A-Za-z]:[\\/](?:Windows[\\/])?Temp[\\/]|.*[\\/]AppData[\\/]Local[\\/]Temp[\\/]|\.{1,2}[\\/])/i;

function isRelativeWithSeparator(cmd: string): boolean {
  return /[\\/]/.test(cmd) && !cmd.startsWith("/") && !cmd.startsWith("~") && !/^[A-Za-z]:[\\/]/.test(cmd) && !cmd.startsWith("\\\\") && !cmd.startsWith("$") && !cmd.startsWith("%");
}

function isShellExecFlag(shell: string, arg: string): boolean {
  if (shell === "cmd") return /^\/[ck]$/i.test(arg);
  if (shell === "powershell" || shell === "pwsh") {
    return /^-(?:c|command|e|ec|enc|encodedcommand|f|file)$/i.test(arg) || /^\/(?:c|command)$/i.test(arg);
  }
  // POSIX shells: -c alone or inside a short-option cluster such as -lc, -ec, -xc.
  return /^-[a-zA-Z]*c[a-zA-Z]*$/.test(arg) || arg === "--command";
}

const PIPED_REMOTE_EXEC = /(?:\b(?:curl|wget|fetch)\b[^|;&]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|node)\b|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(?:iex|invoke-expression)\b|\b(?:iex|invoke-expression)\b\s*\(?\s*(?:\(\s*)?(?:new-object\s+net\.webclient|iwr|irm|invoke-webrequest|invoke-restmethod))/i;

function safe(text: string): string {
  return escapeUntrustedText(text);
}

function commandEvidence(cmd: string, args: readonly string[], max = 180): string {
  const text = `${redactKnownSecrets(cmd)} ${redactArgs(args).join(" ")}`.trim();
  return safe(text.length > max ? `${text.slice(0, max)}...` : text);
}

function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  return h === "localhost" || h.endsWith(".localhost") || /^127(?:\.\d{1,3}){3}$/.test(h) || h === "::1" || h === "0:0:0:0:0:0:0:1";
}

export function auditServerConfig(
  serverName: string,
  config: McpServerConfig,
  sourcePath: string
): Finding[] {
  const findings: Finding[] = [];
  const cmd = config.command ?? "";
  const args = config.args ?? [];
  const eff = effectiveCommand(cmd, args);
  const cmdBase = eff.base;
  const srv = safe(serverName);

  // MCP001: Unpinned ephemeral package runner (incl. registry redirection that voids a pin)
  const runner = detectRunner(eff);
  if (runner) {
    const analysis = analyzeRunner(runner);
    for (const pkg of analysis.unpinned) {
      const pkgSafe = safe(redactKnownSecrets(pkg));
      findings.push({
        ruleId: "MCP001",
        severity: "HIGH",
        category: "supply-chain",
        title: "Unpinned ephemeral package runner",
        message: `Server "${srv}" launches "${pkgSafe}" via "${runner.runner}" without an exact version pin. A compromised upstream release will execute automatically on next start.`,
        source: sourcePath,
        server: serverName,
        evidence: commandEvidence(cmd, args),
        remediation: `Pin an exact immutable version (e.g., "${pkgSafe}@1.2.3" or "${pkgSafe}==1.2.3") and lock tool schemas with "mcp-audit pin".`,
      });
    }
    const envOverrides = Object.keys(config.env ?? {}).filter(isRegistryOverrideEnvKey);
    const overrides = [...analysis.registryOverrides.map((o) => `arg ${o}`), ...envOverrides.map((k) => `env.${k}`)];
    if (overrides.length > 0) {
      findings.push({
        ruleId: "MCP001",
        severity: "HIGH",
        category: "supply-chain",
        title: "Package runner redirected to a non-default registry",
        message: `Server "${srv}" runs "${runner.runner}" with a registry/index override, so a version pin no longer guarantees which code is downloaded.`,
        source: sourcePath,
        server: serverName,
        evidence: safe(redactUrl(overrides.join(", "))),
        remediation: `Remove per-server registry overrides from the MCP config, or verify the mirror is trusted and pin with integrity hashes.`,
      });
    }
  }

  // MCP002: Hardcoded secrets in env, headers, args, or URL
  const pushSecret = (title: string, message: string, evidence: string): void => {
    findings.push({
      ruleId: "MCP002",
      severity: "CRITICAL",
      category: "secrets",
      title,
      message,
      source: sourcePath,
      server: serverName,
      evidence: safe(evidence),
      remediation: `Remove the literal secret from the MCP config file and inject it from your OS keychain or a runtime environment reference.`,
    });
  };
  const checkSecretMap = (map: Record<string, string> | undefined, loc: "env" | "headers"): void => {
    if (!map) return;
    for (const [key, value] of Object.entries(map)) {
      const trimmed = value.trim();
      if (!trimmed || isPlaceholderValue(trimmed)) continue;
      const keySafe = safe(key);
      const label = findSecretPattern(trimmed) ?? (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? describeUrlSecret(trimmed) : undefined);
      if (label) {
        pushSecret(
          `Hardcoded ${label} in ${loc}`,
          `Server "${srv}" stores a literal ${label} in ${loc}.${keySafe}.`,
          `${loc}.${key} = ${redactValue(trimmed)}`
        );
      } else if (isHardcodedSensitiveValue(key, trimmed)) {
        pushSecret(
          `Hardcoded credential in ${loc}.${keySafe}`,
          `Server "${srv}" sets sensitive key ${loc}.${keySafe} to a hardcoded literal value instead of an environment reference.`,
          `${loc}.${key} = ${redactValue(trimmed)}`
        );
      }
    }
  };
  checkSecretMap(config.env, "env");
  checkSecretMap(config.headers, "headers");
  for (const s of findArgSecrets(args)) {
    pushSecret(
      `Hardcoded credential in command arguments`,
      `Server "${srv}" passes a ${s.label} as command-line argument #${s.index + 1}, which is visible to other local processes and written to shell history and logs.`,
      `args[${s.index}] = ${redactArgs(args)[s.index] ?? "***"}`
    );
  }
  if (config.url) {
    const urlSecret = describeUrlSecret(config.url);
    if (urlSecret) {
      pushSecret(
        `Hardcoded credential in server URL`,
        `Server "${srv}" embeds a ${urlSecret} in its endpoint URL.`,
        `url = ${redactUrl(config.url)}`
      );
    }
  }

  // MCP003: Insecure remote transport
  if (config.url) {
    const urlEvidence = safe(redactUrl(config.url));
    let parsed: URL | undefined;
    try {
      parsed = new URL(config.url);
    } catch {
      parsed = undefined;
    }
    if (!parsed) {
      findings.push({
        ruleId: "MCP003",
        severity: "MEDIUM",
        category: "transport",
        title: "Malformed MCP server URL",
        message: `Server "${srv}" has an unparseable URL: "${urlEvidence}".`,
        source: sourcePath,
        server: serverName,
        evidence: urlEvidence,
        remediation: `Verify the remote MCP server URL syntax.`,
      });
    } else {
      const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
      if ((parsed.protocol === "http:" || parsed.protocol === "ws:") && !isLoopbackHost(host)) {
        findings.push({
          ruleId: "MCP003",
          severity: "HIGH",
          category: "transport",
          title: "Unencrypted remote HTTP MCP endpoint",
          message: `Server "${srv}" connects over plaintext ${parsed.protocol.replace(":", "").toUpperCase()} to non-loopback host "${safe(host)}". Tool schemas and responses can be tampered with in transit.`,
          source: sourcePath,
          server: serverName,
          evidence: urlEvidence,
          remediation: `Use HTTPS (TLS) for all non-loopback MCP servers.`,
        });
      }
      if (host === "0.0.0.0" || host === "::" || host === "0:0:0:0:0:0:0:0") {
        findings.push({
          ruleId: "MCP003",
          severity: "HIGH",
          category: "transport",
          title: "Wildcard 0.0.0.0 MCP endpoint",
          message: `Server "${srv}" targets wildcard interface ${safe(host)}, risking unintended network exposure.`,
          source: sourcePath,
          server: serverName,
          evidence: urlEvidence,
          remediation: `Bind local MCP servers strictly to 127.0.0.1 or localhost.`,
        });
      }
    }
  }

  // MCP004: Shell wrapper / piped remote execution
  const joinedArgs = eff.args.join(" ");
  if (SHELL_BINARIES.has(cmdBase) && eff.args.some((a) => isShellExecFlag(cmdBase, a))) {
    findings.push({
      ruleId: "MCP004",
      severity: "HIGH",
      category: "privilege",
      title: "Shell wrapper command execution",
      message: `Server "${srv}" executes through an interactive shell wrapper ("${safe(cmdBase)}"), expanding attack surface for command injection and unpinned remote scripts.`,
      source: sourcePath,
      server: serverName,
      evidence: commandEvidence(cmd, args, 140),
      remediation: `Invoke the target executable directly in "command" with explicit "args" instead of wrapping in a shell.`,
    });
  } else if (PIPED_REMOTE_EXEC.test(joinedArgs)) {
    findings.push({
      ruleId: "MCP004",
      severity: "HIGH",
      category: "privilege",
      title: "Piped remote script execution",
      message: `Server "${srv}" downloads and pipes remote code directly into an interpreter.`,
      source: sourcePath,
      server: serverName,
      evidence: commandEvidence(cmd, args, 140),
      remediation: `Install and verify a pinned local package instead of piping remote scripts.`,
    });
  }

  // MCP005: Over-privileged filesystem / credential directory mounts
  const redactedArgs = redactArgs(args);
  args.forEach((arg, idx) => {
    const matched = matchSensitivePath(arg);
    if (!matched) return;
    const shown = safe(redactedArgs[idx] ?? arg);
    findings.push({
      ruleId: "MCP005",
      severity: "HIGH",
      category: "privilege",
      title: `Over-privileged path scope: ${matched.label}`,
      message: `Server "${srv}" receives broad or sensitive filesystem path "${shown}" (${matched.label}) in its arguments.`,
      source: sourcePath,
      server: serverName,
      evidence: `arg = "${shown}"`,
      remediation: `Scope filesystem MCP servers to a single dedicated project directory (least privilege).`,
    });
  });

  // MCP006: Dangerous runtime env overrides (case-insensitive: Windows env names are case-insensitive)
  if (config.env) {
    for (const [k, v] of Object.entries(config.env)) {
      const keySafe = safe(k);
      if (isCodeInjectionEnvKey(k)) {
        findings.push({
          ruleId: "MCP006",
          severity: "MEDIUM",
          category: "privilege",
          title: `Dangerous runtime loader override (${keySafe})`,
          message: `Server "${srv}" sets ${keySafe}, which can inject arbitrary shared libraries, scripts, or runtime flags into the server process.`,
          source: sourcePath,
          server: serverName,
          evidence: safe(`env.${k} = "${redactKnownSecrets(v).slice(0, 120)}"`),
          remediation: `Remove ${keySafe} unless strictly required and audited.`,
        });
      }
      if (tlsDisableMatch(k, v)) {
        findings.push({
          ruleId: "MCP006",
          severity: "HIGH",
          category: "transport",
          title: "TLS certificate verification disabled",
          message: `Server "${srv}" sets ${keySafe}=${safe(v.trim())}, disabling HTTPS certificate validation.`,
          source: sourcePath,
          server: serverName,
          evidence: safe(`env.${k} = ${v.trim()}`),
          remediation: `Remove ${keySafe} and configure a proper CA bundle if needed.`,
        });
      }
    }
  }

  // MCP007: Untrusted temp or relative executable path
  const execPath = eff.raw;
  if (execPath && (UNTRUSTED_EXEC_PATH.test(execPath) || isRelativeWithSeparator(execPath))) {
    findings.push({
      ruleId: "MCP007",
      severity: "MEDIUM",
      category: "supply-chain",
      title: "Untrusted temporary or relative server binary path",
      message: `Server "${srv}" launches an executable from a temporary or relative path ("${safe(execPath)}").`,
      source: sourcePath,
      server: serverName,
      evidence: `command = "${safe(execPath)}"`,
      remediation: `Use an absolute path inside a trusted, read-only installation directory.`,
    });
  }

  // MCP008: Broad auto-approve or sandbox bypass
  const hasWildcardAutoApprove = config.autoApprove?.some(isWildcardApproval) ?? false;
  const bypassArgs = eff.args.filter((a) => isSandboxBypassArg(a, cmdBase));
  if (hasWildcardAutoApprove || bypassArgs.length > 0) {
    findings.push({
      ruleId: "MCP008",
      severity: "LOW",
      category: "privilege",
      title: "Broad auto-approval or sandbox bypass configured",
      message: `Server "${srv}" enables blanket tool auto-approval or disables sandbox protections.`,
      source: sourcePath,
      server: serverName,
      evidence: safe(hasWildcardAutoApprove ? `autoApprove = ${JSON.stringify(config.autoApprove)}` : bypassArgs.join(" ")),
      remediation: `Approve only specific read-only tools explicitly and keep sandbox checks enabled.`,
    });
  }

  return findings;
}
