import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { auditParsedSources, hardenMcpJsonContent, parseMcpJsonContent } from "../src/index.ts";
import { encodeTags, encodeVariationSelectors } from "./helpers.ts";

const tok = ["ghp", "abcdefghijklmnopqrstuvwxyz0123"].join("_");

function messyConfig(): Record<string, unknown> {
  return {
    $schema: "https://example.invalid/schema.json",
    globalShortcut: "Ctrl+Space",
    mcpServers: {
      risky: {
        command: "npx",
        args: ["-y", "@org/tool@1.0.0", "--no-sandbox", "--dangerously-skip-permissions"],
        env: {
          GITHUB_TOKEN: tok,
          NODE_TLS_REJECT_UNAUTHORIZED: "0",
          ld_preload: "/tmp/x.so",
          BASH_ENV: "/tmp/x.sh",
          HTTPS_PROXY: "http://proxy.corp:8080",
          SSL_CERT_FILE: "/etc/ssl/corp.pem",
          NODE_ENV: "production",
          RETRIES: 3,
        },
        headers: { Authorization: `Bearer ${"Zq8".repeat(10)}`, "X-Trace": "on" },
        autoApprove: ["*", "read_file"],
        customClientField: { nested: [1, 2, { keep: true }] },
        tools: [
          {
            name: `read${"\u200b"}_docs`,
            title: `Docs${encodeTags("x")}`,
            description: `Reads docs.${encodeTags("hidden")} \u{1F468}\u200D\u{1F469}\u200D\u{1F467} ok`,
            inputSchema: {
              type: "object",
              pattern: "^a\u200b$",
              properties: { q: { type: "string", description: `query${encodeVariationSelectors("vs")}`, enum: [`a${"\u202e"}b`] }, ["hid\u200bden"]: { type: "string" }, after: { type: "number" } },
            },
          },
        ],
      },
      clean: { command: "/usr/local/bin/clean", args: ["--port", "8080"] },
    },
    projects: {
      "/work/app": { mcpServers: { inner: { command: "node", env: { NODE_OPTIONS: "--require /tmp/x.js" } } } },
    },
  };
}

describe("fix / hardenMcpJsonContent", () => {
  test("remediates exactly what scan reports and leaves legitimate settings alone", () => {
    const res = hardenMcpJsonContent(JSON.stringify(messyConfig(), null, 2));
    const out = JSON.parse(res.hardenedJson) as ReturnType<typeof messyConfig>;
    const risky = (out["mcpServers"] as Record<string, Record<string, unknown>>)["risky"]!;
    const env = risky["env"] as Record<string, unknown>;
    assert.equal(env["GITHUB_TOKEN"], "${GITHUB_TOKEN}");
    for (const removed of ["NODE_TLS_REJECT_UNAUTHORIZED", "ld_preload", "BASH_ENV"]) assert.equal(removed in env, false, removed);
    assert.equal(env["HTTPS_PROXY"], "http://proxy.corp:8080", "proxy settings are not scan findings and must be kept");
    assert.equal(env["SSL_CERT_FILE"], "/etc/ssl/corp.pem");
    assert.equal(env["NODE_ENV"], "production");
    assert.equal(env["RETRIES"], 3, "non-string values keep their type");
    assert.deepEqual(risky["args"], ["-y", "@org/tool@1.0.0"]);
    assert.deepEqual(risky["autoApprove"], ["read_file"]);
    assert.deepEqual((risky["headers"] as Record<string, string>)["Authorization"], "Bearer ${AUTHORIZATION}");
    assert.equal((risky["headers"] as Record<string, string>)["X-Trace"], "on");
    assert.deepEqual(risky["customClientField"], { nested: [1, 2, { keep: true }] });
    const t = (risky["tools"] as Array<Record<string, unknown>>)[0]!;
    assert.equal(t["name"], "read_docs");
    assert.equal(t["title"], "Docs");
    assert.equal(t["description"], "Reads docs. \u{1F468}\u200D\u{1F469}\u200D\u{1F467} ok", "emoji ZWJ sequences survive");
    const schema = t["inputSchema"] as Record<string, unknown>;
    assert.equal(schema["pattern"], "^a$", "every string TOOL002 reports is cleaned, including regex text");
    const q = (schema["properties"] as Record<string, Record<string, unknown>>)["q"]!;
    assert.equal(q["description"], "query");
    assert.deepEqual(q["enum"], ["ab"]);
    assert.deepEqual(Object.keys(schema["properties"] as object), ["q", "hidden", "after"], "hidden chars stripped from keys, order kept");
    const inner = ((out["projects"] as Record<string, Record<string, Record<string, Record<string, unknown>>>>)["/work/app"]!["mcpServers"]!["inner"]!["env"]) as Record<string, unknown>;
    assert.equal("NODE_OPTIONS" in inner, false, "Claude Code per-project servers are hardened too");
    assert.equal(out["globalShortcut"], "Ctrl+Space");
    assert.deepEqual(Object.keys(out), Object.keys(messyConfig()), "top-level key order preserved");
  });

  test("is idempotent: hardening the output again changes nothing (byte-identical)", () => {
    const once = hardenMcpJsonContent(JSON.stringify(messyConfig(), null, 2));
    assert.ok(once.changes.length > 0);
    const twice = hardenMcpJsonContent(once.hardenedJson);
    assert.equal(twice.changes.length, 0, JSON.stringify(twice.changes));
    assert.equal(twice.hardenedJson, once.hardenedJson);
  });

  test("hardened output scans clean for every auto-fixable rule", () => {
    const once = hardenMcpJsonContent(JSON.stringify(messyConfig(), null, 2));
    const report = auditParsedSources([parseMcpJsonContent(once.hardenedJson, "fixed.json")]);
    const fixable = new Set(["MCP002", "MCP006", "MCP008", "TOOL002"]);
    assert.deepEqual(report.findings.filter((f) => fixable.has(f.ruleId)).map((f) => `${f.ruleId}: ${f.evidence}`), []);
  });

  test("returns the input byte-for-byte when nothing needs fixing", () => {
    const raw = '{\n\t"mcpServers": {"ok": {"command": "/usr/bin/ok"}}\n}';
    const res = hardenMcpJsonContent(raw);
    assert.equal(res.changes.length, 0);
    assert.equal(res.hardenedJson, raw);
  });

  test("preserves indentation style, CRLF line endings, BOM, and trailing newline", () => {
    const body = JSON.stringify({ mcpServers: { a: { command: "/x", autoApprove: ["*"] } } }, null, "\t").replace(/\n/g, "\r\n");
    const res = hardenMcpJsonContent(`\ufeff${body}\r\n`);
    assert.equal(res.changes.length, 1);
    assert.ok(res.hardenedJson.startsWith("\ufeff{\r\n\t\""), JSON.stringify(res.hardenedJson.slice(0, 12)));
    assert.ok(res.hardenedJson.endsWith("}\r\n"));
    assert.equal(res.hardenedJson.replace(/\r\n/g, "").includes("\n"), false, "no bare LF introduced");
    const four = hardenMcpJsonContent(JSON.stringify({ mcpServers: { a: { command: "/x", autoApprove: ["*"] } } }, null, 4));
    assert.ok(four.hardenedJson.includes('\n    "mcpServers"'));
    assert.equal(four.hardenedJson.endsWith("\n"), false, "no trailing newline added when the input had none");
  });

  test("flags JSONC input so callers never silently drop comments", () => {
    const res = hardenMcpJsonContent('{\n  // VS Code allows comments\n  "servers": {"a": {"command": "/x", "autoApprove": ["*"],},},\n}\n');
    assert.equal(res.jsonc, true);
    assert.equal(res.changes.length, 1);
    JSON.parse(res.hardenedJson);
  });

  test("rejects non-object and invalid JSON without echoing file content", () => {
    assert.throws(() => hardenMcpJsonContent("[]"), /Expected a JSON object/);
    assert.throws(() => hardenMcpJsonContent("null"), /Expected a JSON object/);
    assert.throws(() => hardenMcpJsonContent(`OPENAI_API_KEY=${"sk-proj-"}aaaaaaaaaaaaaaaaaaaaaaaa`), (err: Error) => {
      assert.match(err.message, /^Invalid JSON in MCP config/);
      assert.equal(err.message.includes("OPENAI"), false);
      return true;
    });
  });

  test("tolerates hostile shapes: null servers, array env, numeric args, prototype keys", () => {
    const raw = '{"mcpServers":{"a":null,"b":{"env":["x"],"args":[1,"--yolo"],"tools":[null,5,{"name":7}]},"__proto__":{"command":"/x","autoApprove":["*"]}}}';
    const res = hardenMcpJsonContent(raw);
    const out = JSON.parse(res.hardenedJson) as { mcpServers: Record<string, Record<string, unknown> | null> };
    assert.deepEqual(out.mcpServers["b"]!["args"], [1]);
    assert.ok(Object.prototype.hasOwnProperty.call(out.mcpServers, "__proto__"));
    assert.deepEqual((out.mcpServers["__proto__"] as Record<string, unknown>)["autoApprove"], []);
    assert.equal(({} as Record<string, unknown>)["autoApprove"], undefined, "Object.prototype must not be polluted");
  });
});
