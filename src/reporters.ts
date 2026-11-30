import * as crypto from "node:crypto";
import * as path from "node:path";
import { pathToFileURL } from "node:url";
import { safeJsonStringify } from "./json.ts";
import type { AuditReport, Finding, RuleMetadata, Severity } from "./types.ts";
import { escapeMarkdownCell, escapeUntrustedText } from "./unicode.ts";

const t = escapeUntrustedText;

export function formatTextReport(report: AuditReport): string {
  const lines: string[] = [];
  const { summary, findings } = report;

  lines.push(`mcp-audit v${t(report.version)} — MCP Server & Tool-Schema Security Report`);
  lines.push(
    `Scanned ${summary.filesScanned} file(s), ${summary.serversScanned} server(s), ${summary.toolsScanned} tool(s)`
  );
  lines.push(
    `Grade: ${summary.grade}  |  Risk Score: ${summary.riskScore}/100  |  ` +
      `Findings: ${findings.length} (` +
      `${summary.counts.CRITICAL} critical, ${summary.counts.HIGH} high, ` +
      `${summary.counts.MEDIUM} medium, ${summary.counts.LOW} low)`
  );

  if (findings.length === 0) {
    lines.push("");
    lines.push("PASS: No security issues detected.");
    return lines.join("\n");
  }

  lines.push("");
  for (const f of findings) {
    const scope = [f.server ? `server=${t(f.server)}` : "", f.tool ? `tool=${t(f.tool)}` : ""]
      .filter(Boolean)
      .join(" ");
    lines.push(`[${f.severity.padEnd(8)}] ${t(f.ruleId)} ${t(f.title)}`);
    lines.push(`  Target : ${t(f.source)}${scope ? ` (${scope})` : ""}`);
    lines.push(`  Detail : ${t(f.message)}`);
    if (f.evidence) {
      lines.push(`  Proof  : ${t(f.evidence)}`);
    }
    lines.push(`  Fix    : ${t(f.remediation)}`);
    lines.push("");
  }

  return lines.join("\n").trimEnd();
}

/** JSON report; hidden/bidi/C1 characters are `\u`-escaped so the parsed data is unchanged but terminal-safe. */
export function formatJsonReport(report: AuditReport): string {
  return safeJsonStringify(report, 2);
}

export function formatMarkdownReport(report: AuditReport): string {
  const { summary, findings } = report;
  const lines: string[] = [];
  const md = escapeMarkdownCell;

  lines.push(`## mcp-audit v${report.version.replace(/[^0-9A-Za-z.+-]/g, "")} Security Report`);
  lines.push("");
  lines.push(
    `**Grade:** \`${summary.grade}\` | **Risk Score:** \`${summary.riskScore}/100\` | ` +
      `**Scanned:** ${summary.filesScanned} file(s), ${summary.serversScanned} server(s), ${summary.toolsScanned} tool(s)`
  );
  lines.push(
    `**Findings:** ${findings.length} (` +
      `${summary.counts.CRITICAL} critical, ${summary.counts.HIGH} high, ` +
      `${summary.counts.MEDIUM} medium, ${summary.counts.LOW} low)`
  );
  lines.push("");

  if (findings.length === 0) {
    lines.push("> **PASS:** No security issues detected.");
    return lines.join("\n");
  }

  lines.push("| Severity | Rule | Target | Detail | Remediation |");
  lines.push("| :--- | :--- | :--- | :--- | :--- |");
  for (const f of findings) {
    const target = [f.server, f.tool].filter(Boolean).join(" / ") || f.source;
    const ruleId = /^[A-Z]+\d+$/.test(f.ruleId) ? `\`${f.ruleId}\`` : md(f.ruleId);
    lines.push(`| **${f.severity}** | ${ruleId} | ${md(target)} | ${md(f.message)} | ${md(f.remediation)} |`);
  }

  return lines.join("\n");
}

function sarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}

function sarifSecuritySeverity(sev: Severity): string {
  switch (sev) {
    case "CRITICAL":
      return "9.5";
    case "HIGH":
      return "7.5";
    case "MEDIUM":
      return "5.0";
    case "LOW":
      return "2.5";
    case "INFO":
      return "0.5";
  }
}

/** Percent-encodes a relative path for a SARIF `uri` (RFC 3986; SARIF forbids raw non-ASCII). */
function encodeRelativeUri(relPath: string): string {
  return relPath
    .split("/")
    .map((seg) => encodeURIComponent(seg).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`))
    .join("/");
}

interface SarifArtifactLocation {
  uri: string;
  uriBaseId?: string;
}

function toArtifactLocation(source: string, baseDir: string): SarifArtifactLocation {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(source) && !/^[a-z]:[\\/]/i.test(source)) {
    try {
      return { uri: new URL(source).href };
    } catch {
      // fall through and treat as a path
    }
  }
  const abs = path.resolve(baseDir, source);
  const rel = path.relative(baseDir, abs);
  if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) {
    return { uri: encodeRelativeUri(rel.split(path.sep).join("/")), uriBaseId: "%SRCROOT%" };
  }
  return { uri: pathToFileURL(abs).href };
}

/** SARIF plain-text messages interpret `[text](target)` as embedded links; untrusted text must not create them. */
function sarifPlainText(text: string): string {
  return text.replace(/\]\s*\(/g, "] (");
}

export interface SarifOptions {
  /** Directory that relative artifact URIs are expressed against (default: process.cwd(), i.e. the repo root in CI). */
  baseDir?: string;
  /** Project URL advertised as tool.driver.informationUri. */
  informationUri?: string;
}

export function formatSarifReport(report: AuditReport, rules: RuleMetadata[], options?: SarifOptions): string {
  const baseDir = path.resolve(options?.baseDir ?? process.cwd());
  const ruleIndex = new Map(rules.map((r, i) => [r.id, i]));
  const fingerprintSeen = new Map<string, number>();
  let usesSrcRoot = false;

  const results = report.findings.map((f: Finding) => {
    const artifactLocation = toArtifactLocation(f.source, baseDir);
    if (artifactLocation.uriBaseId) usesSrcRoot = true;
    const identity = [f.ruleId, artifactLocation.uri, f.server ?? "", f.tool ?? "", f.title, f.evidence ?? ""].join("\u0000");
    let fingerprint = crypto.createHash("sha256").update(identity, "utf8").digest("hex");
    const occurrence = (fingerprintSeen.get(fingerprint) ?? 0) + 1;
    fingerprintSeen.set(fingerprint, occurrence);
    if (occurrence > 1) fingerprint = `${fingerprint}:${occurrence}`;
    const idx = ruleIndex.get(f.ruleId);
    const logicalLocations = [
      ...(f.server ? [{ name: f.server, kind: "namespace" }] : []),
      ...(f.tool ? [{ name: f.tool, kind: "function" }] : []),
    ];
    return {
      ruleId: f.ruleId,
      ...(idx !== undefined ? { ruleIndex: idx } : {}),
      level: sarifLevel(f.severity),
      message: {
        text: sarifPlainText(`${f.message}${f.evidence ? ` Evidence: ${f.evidence}` : ""} Remediation: ${f.remediation}`),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation,
            region: { startLine: 1 },
          },
          ...(logicalLocations.length > 0 ? { logicalLocations } : {}),
        },
      ],
      partialFingerprints: {
        "mcpAuditFindingHash/v1": fingerprint,
      },
      properties: {
        severity: f.severity,
        category: f.category,
      },
    };
  });

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "mcp-audit",
            version: report.version,
            semanticVersion: report.version,
            informationUri: options?.informationUri ?? "https://github.com/PRAVIN-952006/mcp-audit",
            rules: rules.map((r) => ({
              id: r.id,
              name: r.title.replace(/[^A-Za-z0-9]/g, ""),
              shortDescription: { text: r.title },
              fullDescription: { text: r.summary },
              help: { text: `${r.title}. ${r.summary}` },
              defaultConfiguration: { level: sarifLevel(r.severity) },
              properties: {
                category: r.category,
                "security-severity": sarifSecuritySeverity(r.severity),
                precision: "medium",
                tags: ["security", "mcp", r.category],
              },
            })),
          },
        },
        ...(usesSrcRoot
          ? { originalUriBaseIds: { "%SRCROOT%": { uri: pathToFileURL(`${baseDir}${path.sep}`).href } } }
          : {}),
        results,
      },
    ],
  };

  return safeJsonStringify(sarif, 2);
}
