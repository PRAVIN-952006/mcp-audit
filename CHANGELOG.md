# Changelog

All notable changes to `mcp-audit` are documented in this file.

## [1.0.0] - 2026-11-30
### Added
- **Dedicated v1.0.0 test suites (`node:test`):** Added adversarial rule-evasion coverage across all 21 rules (`test/rules-adversarial.test.ts`), benign real-world MCP false-positive corpus (`test/rules-benign.test.ts`), hostile local stdio & HTTP/SSE server tests (`test/probe-hostile.test.ts`), lockfile canonicalization/drift/prototype-safety tests (`test/lockfile.test.ts`), `fix` idempotency tests (`test/harden.test.ts`), SARIF 2.1.0 + Markdown/terminal escaping tests (`test/reporters.test.ts`), and compiled `dist/cli.js` end-to-end tests (`test/cli-e2e.test.ts`).
- **Single-pass SARIF output flag (`--sarif-file <path>`):** Writes a SARIF 2.1.0 file alongside the normal report in one scan/probe pass so live servers are never probed twice.
- **Dynamic versioning (`--version` / `-v`):** Reads version from `package.json` across CLI, probe `clientInfo`, and SARIF `tool.driver.version`.
- **JSONC & BOM tolerance:** Discovers and scans VS Code-style JSONC configs (`//`, `/* */`, trailing commas) and UTF-8 BOM files; `fix --write` refuses to rewrite JSONC so user comments are never silently stripped.
- **Tools pagination & protocol support:** Follows `tools/list` `nextCursor` pagination (bounded with cycle detection) over both stdio and Streamable-HTTP/SSE, sends `notifications/initialized`, and validates `MCP-Protocol-Version` / `Mcp-Session-Id`.

### Fixed
- **Live HTTP hostname probing (`src/probe.ts`):** Fixed custom DNS-pinned `lookup` to handle Node's `{ all: true }` Happy Eyeballs callback signature (previously threw `Invalid IP address: undefined` on hostname URLs).
- **Hostile SSE & stdio resilience (`src/probe.ts`):** Stream-parses SSE incrementally (matching by JSON-RPC `id`, reassembling multi-line `data:` frames, stopping immediately on match), enforces byte/line/timeout caps, kills entire detached process groups (including grandchildren) on timeout/exit, blocks redirects, rejects credentialed URLs, and blocks `=`-smuggled environment variable keys.
- **Rule bypasses & false positives (`src/rules/`):** Replaced recursive schema walking with a bounded iterative walk covering `anyOf`/`oneOf`/`allOf`/`$defs`/`definitions`/nested properties/annotations; added Unicode variation-selector stego decoding, NFKC/confusable normalization, word-token capability matching (`TOOL007`/`TOOL009`), registry-override detection (`MCP001`), arg/URL secret scanning & redaction (`MCP002`), and excluded `.env.example`/template suffixes from `TOOL003`.
- **Prototype-pollution & fail-closed lockfile safety (`src/lockfile.ts`, `src/discover.ts`):** Switched server/tool maps to null-prototype objects and `Object.hasOwn` lookups so servers or tools named `__proto__`, `constructor`, or `toString` cannot bypass auditing or rug-pull verification; malformed or `null` lockfiles now fail closed; secrets in `args`/URLs are redacted before writing lockfiles.
- **SARIF 2.1.0 & Markdown/terminal escaping (`src/reporters.ts`):** Added GitHub Code Scanning required fields (`help.text`, `partialFingerprints`, `defaultConfiguration`, `ruleIndex`, percent-encoded `%SRCROOT%` relative URIs), neutralized embedded SARIF links, escaped HTML/Markdown syntax in Step Summary tables, and escaped control/bidi characters in terminal output.
- **CLI & `action.yml` hardening (`src/cli.ts`, `action.yml`):** Atomic permission-preserving writes for `fix --write` and `pin`, clean exit codes (`0`/`1`/`2`) with no unhandled stack traces or EPIPE crashes, sanitized JSON parse errors (no file-content echoing), and `action.yml` now uses `"$GITHUB_ACTION_PATH"` and single-pass `--sarif-file`.

## [0.5.0] - 2026-11-25
### Added
- **Cross-server Toxic Flow / Lethal Trifecta detection (`TOOL009`):** Flags MCP sessions combining untrusted external-content readers, private local/data access, and outbound messaging/network sinks (bringing the rule engine to **21 built-in rules**).
- **GitHub Step Summary / PR Comment Markdown reporter (`--format markdown`):** Generates ready-to-post Markdown summary tables with Grade, Risk Score, and per-finding remediations.
- **Rule suppression flag (`--ignore <rule1,rule2>`):** Allows intentional CI exceptions with automatic grade/risk-score recalculation.
- **Upgraded terminal hero visual (`assets/demo.svg`), 3-engine architecture diagram (`assets/architecture.svg`), GitHub Issue/PR templates, and expanded 20-repo empirical ecosystem benchmark (`docs/ECOSYSTEM_AUDIT.md`).**

## [0.4.0] - 2026-11-25
### Added
- **Auto-hardening (`mcp-audit fix <file> [--write]`):** Dry-run preview and in-place remediation for hardcoded secrets, `NODE_TLS_REJECT_UNAUTHORIZED=0`, wildcard `autoApprove`, and invisible Unicode Tag steganography.
- **Zero-install CLI support (`npx github:PRAVIN-952006/mcp-audit`):** Added `#!/usr/bin/env node` shebang and `prepare` build hook so anyone can run `mcp-audit` without cloning first.
- **README badges & comparison matrix** highlighting zero-dependency offline execution, Unicode Tag decoding, and GitHub Code Scanning SARIF 2.1.0 output.

## [0.3.0] - 2026-11-23
### Added
- **Live Streamable-HTTP / SSE probing (`probeHttpServer`):** Supports remote MCP servers via JSON-RPC 2.0 `initialize` -> `Mcp-Session-Id` -> `tools/list`, parsing both `application/json` and `text/event-stream` SSE frames.
- **Reusable GitHub Action (`action.yml`):** Composite action supporting `path`, `probe`, `lockfile`, `fail-on`, and `sarif-file` inputs for GitHub Code Scanning.
- **Visual terminal demo (`assets/demo.svg`)** embedded in `README.md`.
- **Hardened reference config (`examples/hardened-mcp.json`)** and `CONTRIBUTING.md`.

## [0.2.0] - 2026-11-23
### Added
- **Live stdio JSON-RPC 2.0 probing (`mcp-audit probe` / `--probe`):** Spawns local stdio MCP servers with a strict timeout, fetches live `tools/list` definitions, and audits them for poisoning, steganography, and rug-pull drift.
- End-to-end live stdio mock MCP server test.

## [0.1.0] - 2026-11-23
### Added
- Zero-dependency TypeScript CLI and library (`"dependencies": {}`).
- 20 security rules: `MCP001`–`MCP008` (static config), `TOOL001`–`TOOL008` (tool poisoning, Unicode Tag steganography decoding, shadowing, schema checks), and `RUG001`–`RUG004` (SHA-256 canonical-JSON rug-pull lockfile).
- Auto-discovery for Claude Desktop, Cursor, VS Code, Claude Code, and Windsurf.
- Text, JSON, and SARIF 2.1.0 reporters.
