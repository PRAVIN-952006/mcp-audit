import * as fs from "node:fs";
import * as path from "node:path";
import { getDefaultDiscoveryCandidates, loadMcpFile, parseMcpJsonContent, type ParseOptions } from "./discover.ts";
import { describeChange, hardenMcpJsonContent, type HardenChange, type HardenResult } from "./harden.ts";
import { canonicalJson, safeJsonStringify } from "./json.ts";
import { buildLockfile, RUGPULL_RULES, validateLockfile, verifyAgainstLockfile } from "./lockfile.ts";
import { probeHttpServer, probeStdioServer, type ProbeResult, type ProbeSecurityOptions } from "./probe.ts";
import { formatJsonReport, formatMarkdownReport, formatSarifReport, formatTextReport, type SarifOptions } from "./reporters.ts";
import { auditServerConfig, CONFIG_RULES } from "./rules/config-rules.ts";
import { auditToolsAcrossServers, TOOL_RULES, type ToolAuditInput } from "./rules/tool-rules.ts";
import {
  SEVERITY_RANK,
  SEVERITY_WEIGHT,
  type AuditReport,
  type AuditSummary,
  type Finding,
  type Lockfile,
  type ParsedMcpSource,
  type RuleMetadata,
  type Severity,
} from "./types.ts";
import { TOOL_VERSION } from "./version.ts";

export { TOOL_VERSION };

export const ALL_RULES: RuleMetadata[] = [...CONFIG_RULES, ...TOOL_RULES, ...RUGPULL_RULES];

export {
  buildLockfile,
  canonicalJson,
  describeChange,
  formatJsonReport,
  formatMarkdownReport,
  formatSarifReport,
  formatTextReport,
  getDefaultDiscoveryCandidates,
  hardenMcpJsonContent,
  loadMcpFile,
  parseMcpJsonContent,
  probeHttpServer,
  probeStdioServer,
  safeJsonStringify,
  validateLockfile,
  verifyAgainstLockfile,
};
export type { HardenChange, HardenResult, ParseOptions, ProbeResult, ProbeSecurityOptions, SarifOptions };
export type * from "./types.ts";

function computeGrade(score: number): AuditSummary["grade"] {
  if (score === 0) return "A";
  if (score <= 15) return "B";
  if (score <= 35) return "C";
  if (score <= 65) return "D";
  return "F";
}

/**
 * Live-probes every enabled server. Disabled servers are never launched or contacted.
 * Discovered tools replace the server's static `tools` so they flow into the audit.
 */
export async function probeSourcesLive(
  sources: ParsedMcpSource[],
  timeoutMs = 5000,
  securityOptions?: ProbeSecurityOptions
): Promise<ProbeResult[]> {
  const results: ProbeResult[] = [];
  for (const src of sources) {
    for (const [serverName, cfg] of Object.entries(src.servers)) {
      if (cfg.disabled) continue;
      let res: ProbeResult | undefined;
      if (cfg.command) {
        res = await probeStdioServer(serverName, cfg, timeoutMs, securityOptions);
      } else if (cfg.url) {
        res = await probeHttpServer(serverName, cfg, timeoutMs, fetch, securityOptions);
      }
      if (!res) continue;
      results.push(res);
      if (res.tools.length > 0) {
        cfg.tools = res.tools;
      }
    }
  }
  return results;
}

export interface AuditOptions {
  lockfile?: Lockfile;
  lockfilePath?: string;
  ignoreRules?: string[];
}

export function auditParsedSources(sources: ParsedMcpSource[], options?: AuditOptions): AuditReport {
  let findings: Finding[] = [];
  const toolInputs: ToolAuditInput[] = [];
  let serversScanned = 0;
  let toolsScanned = 0;

  for (const src of sources) {
    for (const [serverName, cfg] of Object.entries(src.servers)) {
      // Disabled servers are still audited: several clients ignore `disabled`, and it can be flipped at any time.
      serversScanned++;
      findings.push(...auditServerConfig(serverName, cfg, src.sourcePath));
      if (cfg.tools && cfg.tools.length > 0) {
        toolsScanned += cfg.tools.length;
        toolInputs.push({ server: serverName, sourcePath: src.sourcePath, tools: cfg.tools });
      }
    }
    for (const group of src.standaloneTools) {
      toolsScanned += group.tools.length;
      toolInputs.push({ server: group.server, sourcePath: src.sourcePath, tools: group.tools });
    }
  }

  findings.push(...auditToolsAcrossServers(toolInputs));

  // Any supplied lockfile value (even null from a corrupted file) is verified, so bad input fails closed.
  if (options && options.lockfile !== undefined) {
    findings.push(
      ...verifyAgainstLockfile(sources, options.lockfile, options.lockfilePath ?? "mcp-audit.lock.json")
    );
  }

  if (options?.ignoreRules && options.ignoreRules.length > 0) {
    const ignored = new Set(options.ignoreRules.map((r) => r.trim().toUpperCase()).filter(Boolean));
    findings = findings.filter((f) => !ignored.has(f.ruleId.toUpperCase()));
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const counts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };
  let rawScore = 0;
  for (const f of findings) {
    counts[f.severity]++;
    rawScore += SEVERITY_WEIGHT[f.severity];
  }
  const riskScore = Math.min(100, rawScore);

  return {
    tool: "mcp-audit",
    version: TOOL_VERSION,
    scannedAt: new Date().toISOString(),
    summary: {
      filesScanned: sources.length,
      serversScanned,
      toolsScanned,
      counts,
      riskScore,
      grade: computeGrade(riskScore),
    },
    findings,
  };
}

/**
 * Loads explicit files/directories, or auto-discovers known client configs when `targetPaths` is empty.
 * Explicit files must parse (errors propagate). Unparseable auto-discovered files and non-MCP `.json`
 * files inside a scanned directory are skipped and reported through `onWarning` instead of silently.
 */
export function loadSourcesFromPaths(targetPaths: string[], onWarning?: (message: string) => void): ParsedMcpSource[] {
  const sources: ParsedMcpSource[] = [];
  const parseOpts: ParseOptions = onWarning ? { onWarning } : {};
  const tryLoad = (filePath: string, hint: string): void => {
    try {
      sources.push(loadMcpFile(filePath, hint, parseOpts));
    } catch (err: unknown) {
      onWarning?.(`skipped ${filePath}: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  if (targetPaths.length === 0) {
    for (const cand of getDefaultDiscoveryCandidates()) tryLoad(cand.filePath, cand.clientHint);
    return sources;
  }

  for (const p of targetPaths) {
    const resolved = path.resolve(p);
    let stat: fs.Stats;
    try {
      stat = fs.statSync(resolved);
    } catch {
      throw new Error(`Path not found: ${resolved}`);
    }
    if (stat.isDirectory()) {
      const entries = fs.readdirSync(resolved).filter((e) => e.endsWith(".json")).sort();
      for (const entry of entries) {
        const full = path.join(resolved, entry);
        let isFile = false;
        try {
          isFile = fs.statSync(full).isFile();
        } catch {
          isFile = false;
        }
        if (isFile) tryLoad(full, "Custom");
      }
    } else {
      sources.push(loadMcpFile(resolved, "Custom", parseOpts));
    }
  }
  return sources;
}

export function shouldFailBuild(report: AuditReport, failOn?: Severity): boolean {
  if (!failOn) return false;
  const threshold = SEVERITY_RANK[failOn];
  return report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
}
