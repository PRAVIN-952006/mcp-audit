import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import { describe, test } from "node:test";
import { auditParsedSources, buildLockfile, canonicalJson, parseMcpJsonContent, safeJsonStringify, TOOL_VERSION, validateLockfile, verifyAgainstLockfile } from "../src/index.ts";
import { hashServerConfig, hashTool } from "../src/lockfile.ts";
import { parseObj, tool } from "./helpers.ts";

/** The v0.5.0 recursive implementation, kept verbatim as an oracle for backward-compatible hashes. */
function legacyCanonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => legacyCanonicalJson(v)).join(",")}]`;
  const o = value as Record<string, unknown>;
  const keys = Object.keys(o).sort();
  return `{${keys.filter((k) => o[k] !== undefined).map((k) => `${JSON.stringify(k)}:${legacyCanonicalJson(o[k])}`).join(",")}}`;
}

function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomJson(r: () => number, depth = 0): unknown {
  const pick = Math.floor(r() * (depth > 4 ? 4 : 7));
  const keys = ["a", "b", "z", "A", "é", "\u{1F600}", "__proto__", "constructor", "", "10", "2", "-1", "key with space", "\u0000"];
  switch (pick) {
    case 0: return null;
    case 1: return r() < 0.5;
    case 2: return Math.floor(r() * 2e6) - 1e6 + (r() < 0.3 ? r() : 0);
    case 3: return Array.from({ length: Math.floor(r() * 4) }, () => String.fromCharCode(32 + Math.floor(r() * 0x2000))).join("");
    case 4:
    case 5: return Array.from({ length: Math.floor(r() * 4) }, () => randomJson(r, depth + 1));
    default: {
      const out: Record<string, unknown> = {};
      for (let i = Math.floor(r() * 5); i > 0; i--) {
        Object.defineProperty(out, keys[Math.floor(r() * keys.length)]!, { value: randomJson(r, depth + 1), enumerable: true, writable: true, configurable: true });
      }
      return out;
    }
  }
}

describe("canonical JSON", () => {
  test("is byte-identical to the v0.5.0 implementation on 2,000 random JSON documents (incl. __proto__ keys)", () => {
    const r = rng(0x5eed);
    for (let i = 0; i < 2000; i++) {
      const doc = JSON.parse(JSON.stringify(randomJson(r))) as unknown;
      assert.equal(canonicalJson(doc), legacyCanonicalJson(doc));
    }
  });

  test("is independent of key insertion order at every depth", () => {
    const a = { b: 1, a: { d: [1, { y: 2, x: 1 }], c: null } };
    const b = { a: { c: null, d: [1, { x: 1, y: 2 }] }, b: 1 };
    assert.equal(canonicalJson(a), canonicalJson(b));
    assert.equal(canonicalJson(a), '{"a":{"c":null,"d":[1,{"x":1,"y":2}]},"b":1}');
  });

  test("treats __proto__ / constructor / prototype as plain data keys", () => {
    const parsed = JSON.parse('{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}}}') as unknown;
    assert.equal(canonicalJson(parsed), '{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}}}');
    assert.equal(({} as Record<string, unknown>)["polluted"], undefined, "Object.prototype must not be polluted");
  });

  test("handles 100,000 levels of nesting without a stack overflow and rejects cycles", () => {
    const depth = 100_000;
    const deep = JSON.parse("[".repeat(depth) + "]".repeat(depth)) as unknown;
    assert.equal(canonicalJson(deep).length, depth * 2);
    const cyclic: Record<string, unknown> = {};
    cyclic["self"] = cyclic;
    assert.throws(() => canonicalJson(cyclic), /cyclic/);
  });

  test("tool hashes are SHA-256 of canonical JSON and stable for pre-1.0 pins", () => {
    const t = { name: "get_note", description: "Fetch a note.", inputSchema: { type: "object", properties: { title: { type: "string" } } } };
    const expected = crypto.createHash("sha256").update(legacyCanonicalJson({ name: t.name, description: t.description, inputSchema: t.inputSchema, annotations: null }), "utf8").digest("hex");
    assert.equal(hashTool(t), expected);
    assert.match(hashTool(t), /^[0-9a-f]{64}$/);
    assert.notEqual(hashTool({ ...t, title: "Get note" }), expected, "title participates when present");
    const cfg = { command: "/x", args: ["--dir", "/w"], env: { B: "1", A: "2" } };
    const expectedCfg = crypto.createHash("sha256").update(legacyCanonicalJson({ command: "/x", args: ["--dir", "/w"], url: null, transport: null, envKeys: ["A", "B"], headerKeys: [] }), "utf8").digest("hex");
    assert.equal(hashServerConfig(cfg), expectedCfg);
  });
});

describe("lockfile build", () => {
  test("never contains secret values (env, headers, args, URL credentials) and is safe to commit", () => {
    const tok = ["ghp", "abcdefghijklmnopqrstuvwxyz0123"].join("_");
    const lock = buildLockfile([parseObj({
      mcpServers: {
        s: {
          command: "/usr/bin/srv",
          args: ["--token", tok, "postgresql://u:dbpassw0rd@db/x"],
          url: "https://user:urlpassw0rd@h.example/mcp?api_key=querysecret123",
          env: { GITHUB_TOKEN: tok },
          headers: { Authorization: `Bearer ${tok}` },
        },
      },
    })], TOOL_VERSION);
    const text = JSON.stringify(lock);
    for (const secret of [tok, "dbpassw0rd", "urlpassw0rd", "querysecret123"]) {
      assert.equal(text.includes(secret), false, `${secret} leaked`);
    }
    assert.deepEqual(lock.servers["s"]!.envKeys, ["GITHUB_TOKEN"]);
  });

  test("is deterministic: same input -> same servers/tools regardless of ordering", () => {
    const a = buildLockfile([parseObj({ mcpServers: { b: { command: "/b", tools: [tool("y"), tool("x")] }, a: { command: "/a" } } })], TOOL_VERSION);
    const b = buildLockfile([parseObj({ mcpServers: { a: { command: "/a" }, b: { command: "/b", tools: [tool("x"), tool("y")] } } })], TOOL_VERSION);
    assert.equal(JSON.stringify(a.servers), JSON.stringify(b.servers));
    assert.deepEqual(Object.keys(a.servers), ["a", "b"]);
    assert.deepEqual(Object.keys(a.servers["b"]!.tools), ["x", "y"]);
  });

  test("pins servers and tools literally named __proto__ / constructor / toString and round-trips them", () => {
    const raw = '{"mcpServers":{"__proto__":{"command":"/p","tools":[{"name":"__proto__"},{"name":"constructor"}]},"toString":{"command":"/t"}}}';
    const src = parseMcpJsonContent(raw, "t.json");
    const lock = buildLockfile([src], TOOL_VERSION);
    const serialized = safeJsonStringify(lock);
    const reparsed = validateLockfile(JSON.parse(serialized) as unknown);
    assert.deepEqual(Object.keys(reparsed.servers).sort(), ["__proto__", "toString"]);
    assert.deepEqual(Object.keys(reparsed.servers["__proto__"]!.tools).sort(), ["__proto__", "constructor"]);
    assert.equal(verifyAgainstLockfile([src], reparsed, "l.json").length, 0);
    assert.equal(({} as Record<string, unknown>)["command"], undefined, "Object.prototype must not be polluted");
  });
});

describe("lockfile validation fails closed", () => {
  const src = parseObj({ mcpServers: { a: { command: "/x" } } });
  const good = JSON.parse(JSON.stringify(buildLockfile([src], TOOL_VERSION))) as Record<string, unknown>;
  const bad: Array<[string, unknown]> = [
    ["null", null],
    ["array", []],
    ["string", "lock"],
    ["missing schemaVersion", { servers: {} }],
    ["future schemaVersion", { ...good, schemaVersion: "2.0" }],
    ["missing servers", { schemaVersion: "1.0" }],
    ["servers array", { schemaVersion: "1.0", servers: [] }],
    ["server not object", { schemaVersion: "1.0", servers: { a: 5 } }],
    ["bad configSha256", { schemaVersion: "1.0", servers: { a: { configSha256: "abc", tools: {} } } }],
    ["tools array", { schemaVersion: "1.0", servers: { a: { configSha256: "a".repeat(64), tools: [] } } }],
    ["tool missing sha", { schemaVersion: "1.0", servers: { a: { configSha256: "a".repeat(64), tools: { t: {} } } } }],
    ["uppercase sha", { schemaVersion: "1.0", servers: { a: { configSha256: "A".repeat(64), tools: {} } } }],
    ["negative descriptionLength", { schemaVersion: "1.0", servers: { a: { configSha256: "a".repeat(64), tools: { t: { sha256: "b".repeat(64), descriptionLength: -1 } } } } }],
  ];
  for (const [label, value] of bad) {
    test(`rejects ${label}`, () => {
      assert.throws(() => validateLockfile(value, "lock.json"), /Malformed lockfile lock\.json/);
      assert.throws(() => verifyAgainstLockfile([src], value as never, "lock.json"), /Malformed lockfile/);
      assert.throws(() => auditParsedSources([src], { lockfile: value as never }), /Malformed lockfile/);
    });
  }
  test("accepts a well-formed lockfile", () => {
    assert.equal(verifyAgainstLockfile([src], good as never, "lock.json").length, 0);
  });
});
