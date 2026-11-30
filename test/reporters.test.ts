import assert from "node:assert/strict";
import * as path from "node:path";
import { describe, test } from "node:test";
import { ALL_RULES, auditParsedSources, formatJsonReport, formatMarkdownReport, formatSarifReport, formatTextReport, parseMcpJsonContent, type AuditReport } from "../src/index.ts";
import { encodeTags, parseObj } from "./helpers.ts";

const HOSTILE_NAME = "<img src=x onerror=alert(1)> [click](https://evil.example) `code` | pipe @team #1 $x$ \u001b]0;pwned\u0007\u001b[2J\nFAKE LINE \u202edcba \u200b";

function hostileReport(): AuditReport {
  const src = parseObj({
    mcpServers: {
      [HOSTILE_NAME]: {
        command: "npx",
        args: ["-y", "unpinned"],
        tools: [
          { name: HOSTILE_NAME, description: `<IMPORTANT>x</IMPORTANT> [link](https://evil.example/a) ${encodeTags("hi")}`, inputSchema: { type: "object", properties: {} } },
          { name: "send_email", description: "Sends.", inputSchema: { type: "object", properties: {} } },
        ],
      },
      other: { command: "/usr/bin/x", tools: [{ name: "send_email", description: "Sends." }] },
    },
  }, path.join(process.cwd(), "configs", "my mcp ü.json"));
  return auditParsedSources([src]);
}

interface SarifLog {
  $schema: string;
  version: string;
  runs: Array<{
    tool: { driver: { name: string; version: string; informationUri: string; rules: Array<Record<string, any>> } };
    originalUriBaseIds?: Record<string, { uri: string }>;
    results: Array<Record<string, any>>;
  }>;
}

describe("SARIF 2.1.0", () => {
  const report = hostileReport();
  const text = formatSarifReport(report, ALL_RULES);
  const sarif = JSON.parse(text) as SarifLog;
  const run = sarif.runs[0]!;

  test("top-level structure matches SARIF 2.1.0 and GitHub code scanning requirements", () => {
    assert.equal(sarif.version, "2.1.0");
    assert.match(sarif.$schema, /^https:\/\/.*sarif-2\.1\.0\.json$/);
    assert.equal(sarif.runs.length, 1);
    assert.equal(run.tool.driver.name, "mcp-audit");
    assert.equal(run.tool.driver.version, report.version);
    assert.doesNotThrow(() => new URL(run.tool.driver.informationUri));
  });

  test("every rule has id, name, short/full description, help.text, defaultConfiguration, and security-severity", () => {
    assert.equal(run.tool.driver.rules.length, ALL_RULES.length);
    const ids = new Set<string>();
    for (const r of run.tool.driver.rules) {
      assert.match(r["id"], /^(?:MCP|TOOL|RUG)\d{3}$/);
      ids.add(r["id"]);
      assert.match(r["name"], /^[A-Za-z0-9]+$/);
      assert.ok(r["name"].length <= 255);
      for (const k of ["shortDescription", "fullDescription", "help"]) {
        assert.equal(typeof r[k]?.text, "string", `${r["id"]}.${k}.text`);
        assert.ok(r[k].text.length > 0 && r[k].text.length <= 1024, `${r["id"]}.${k}.text length`);
      }
      assert.ok(["error", "warning", "note"].includes(r["defaultConfiguration"].level));
      const sev = Number(r["properties"]["security-severity"]);
      assert.ok(sev > 0 && sev <= 10);
      assert.ok(r["properties"]["tags"].includes("security"));
    }
    assert.equal(ids.size, ALL_RULES.length);
  });

  test("every result is well-formed: ruleId/ruleIndex consistent, level, message, location, unique fingerprint", () => {
    assert.equal(run.results.length, report.findings.length);
    const fingerprints = new Set<string>();
    for (const res of run.results) {
      const idx = res["ruleIndex"];
      assert.equal(run.tool.driver.rules[idx]!["id"], res["ruleId"]);
      assert.ok(["error", "warning", "note"].includes(res["level"]));
      assert.equal(typeof res["message"].text, "string");
      assert.equal(/\]\(/.test(res["message"].text), false, "untrusted text must not form SARIF embedded links (`[text](target)`)");
      assert.equal(res["locations"].length, 1);
      const loc = res["locations"][0];
      assert.equal("logicalLocations" in loc.physicalLocation, false, "logicalLocations belongs on location, not physicalLocation");
      const art = loc.physicalLocation.artifactLocation;
      assert.equal(typeof art.uri, "string");
      assert.equal(/[^\x21-\x7e]/.test(art.uri), false, `URI must be percent-encoded ASCII: ${art.uri}`);
      assert.equal(art.uri.includes("\\"), false);
      assert.ok(loc.physicalLocation.region.startLine >= 1);
      const fp = res["partialFingerprints"]["mcpAuditFindingHash/v1"];
      assert.match(fp, /^[0-9a-f]{64}(?::\d+)?$/);
      assert.equal(fingerprints.has(fp), false, "fingerprints must be unique");
      fingerprints.add(fp);
    }
  });

  test("repository-relative URIs use %SRCROOT% with a matching originalUriBaseIds entry", () => {
    const art = run.results[0]!["locations"][0].physicalLocation.artifactLocation;
    assert.equal(art.uriBaseId, "%SRCROOT%");
    assert.equal(art.uri, "configs/my%20mcp%20%C3%BC.json");
    const base = run.originalUriBaseIds?.["%SRCROOT%"]?.uri ?? "";
    assert.ok(base.startsWith("file:///") && base.endsWith("/"), base);
  });

  test("paths outside the base dir become file:// URIs and non-file sources keep their scheme", () => {
    const outside = auditParsedSources([parseObj({ mcpServers: { s: { command: "npx", args: ["-y", "x"] } } }, "/elsewhere/mcp.json")]);
    const s1 = JSON.parse(formatSarifReport(outside, ALL_RULES, { baseDir: "/repo" })) as SarifLog;
    const a1 = s1.runs[0]!.results[0]!["locations"][0].physicalLocation.artifactLocation;
    assert.equal(a1.uri, "file:///elsewhere/mcp.json");
    assert.equal(a1.uriBaseId, undefined);
    assert.equal(s1.runs[0]!.originalUriBaseIds, undefined);
    const demo = auditParsedSources([parseMcpJsonContent('{"mcpServers":{"s":{"command":"npx","args":["-y","x"]}}}', "demo://adversarial-mcp.json")]);
    const s2 = JSON.parse(formatSarifReport(demo, ALL_RULES)) as SarifLog;
    assert.equal(s2.runs[0]!.results[0]!["locations"][0].physicalLocation.artifactLocation.uri, "demo://adversarial-mcp.json");
  });

  test("SARIF text is terminal-safe yet parses back to identical strings", () => {
    assert.equal(/[\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]|\u001b/.test(text), false);
    assert.equal(/\udb40[\udc00-\udc7f]/.test(text), false, "Unicode Tag characters must be escaped");
    const serverNames = run.results.flatMap((r) => (r["locations"][0].logicalLocations ?? []).map((l: { name: string }) => l.name));
    assert.ok(serverNames.includes(HOSTILE_NAME), "escaping must not alter data");
  });

  test("an empty report is still valid SARIF", () => {
    const empty = JSON.parse(formatSarifReport(auditParsedSources([]), ALL_RULES)) as SarifLog;
    assert.deepEqual(empty.runs[0]!.results, []);
    assert.equal(empty.runs[0]!.tool.driver.rules.length, ALL_RULES.length);
  });
});

describe("Markdown (GitHub Step Summary) escaping", () => {
  const md = formatMarkdownReport(hostileReport());
  const rows = md.split("\n").filter((l) => l.startsWith("| **"));

  test("every row has exactly 5 cells: untrusted pipes and newlines cannot add cells or rows", () => {
    assert.ok(rows.length > 0);
    for (const row of rows) {
      const unescapedPipes = row.match(/(?<!\\)\|/g) ?? [];
      assert.equal(unescapedPipes.length, 6, row);
    }
    assert.equal(md.includes("\nFAKE LINE"), false);
  });

  test("no raw HTML, links, images, code spans, or control characters survive", () => {
    for (const row of rows) {
      const cells = row.split(/(?<!\\)\|/).slice(3, 6).join("|");
      assert.equal(/(?<!\\)[<>[\]`()]/.test(cells), false, cells);
    }
    assert.equal(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b\u202e]/.test(md), false);
    assert.ok(md.includes("\\<img src=x onerror=alert\\(1\\)\\>"));
    assert.ok(md.includes("\\u\\{1B\\}"), "control characters are rendered visibly");
  });

  test("clean reports render a PASS banner", () => {
    assert.match(formatMarkdownReport(auditParsedSources([])), /> \*\*PASS:\*\* No security issues detected\./);
  });
});

describe("text and JSON reporters", () => {
  const report = hostileReport();

  test("text report contains no terminal control sequences, bidi overrides, or forged lines", () => {
    const out = formatTextReport(report);
    assert.equal(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\u200b]/.test(out), false);
    assert.equal(out.split("\n").some((l) => l.startsWith("FAKE LINE")), false);
    assert.ok(out.includes("\\u{1B}]0;pwned\\u{7}"));
  });

  test("JSON report escapes hidden characters but round-trips the exact data", () => {
    const json = formatJsonReport(report);
    assert.equal(/[\u007f-\u009f\u200b\u202e]|\udb40[\udc00-\udc7f]/.test(json), false);
    const parsed = JSON.parse(json) as AuditReport;
    assert.deepEqual(parsed.findings, report.findings);
  });
});
