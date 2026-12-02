# mcp-audit

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json) [![Security Rules: 21](https://img.shields.io/badge/security%20rules-21-red.svg)](#built-in-rule-catalog) [![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](#github-actions-integration-drop-in-action) [![Node >=22.18](https://img.shields.io/badge/node-%3E%3D22.18-339933.svg)](package.json)

**Zero-dependency security scanner, live stdio & Streamable-HTTP/SSE prober, and cryptographic rug-pull detector for Model Context Protocol (MCP) servers.**

![mcp-audit demo](assets/demo.svg)

> **Empirical Ecosystem Check (Nov 2026):** Auditing parseable `README.md` install configs across the top 20 public MCP server repositories on GitHub (`>=3,500` stars), **80.0% (16/20)** recommend unpinned ephemeral `npx -y` / `uvx` runners (`MCP001`)—meaning an upstream package takeover or silent tool-schema rug-pull executes on next restart. See the full reproducible table in [`docs/ECOSYSTEM_AUDIT.md`](docs/ECOSYSTEM_AUDIT.md).

AI coding agents and desktop assistants (Claude Desktop, Cursor, VS Code, Claude Code, Windsurf) load local and remote MCP servers directly from JSON configs—and inject every server's tool descriptions straight into the model's context window. `mcp-audit` catches **tool poisoning**, **invisible Unicode Tag steganography** (with automatic payload decoding), **cross-server tool shadowing**, **hardcoded credentials**, **over-privileged mounts**, and **silent rug-pull schema mutations** in milliseconds.

---

### Why `mcp-audit`?
- **Zero runtime dependencies** (`"dependencies": {}`): pure Node.js built-ins + strict TypeScript—no supply-chain bloat.
- **Live JSON-RPC 2.0 probing (`mcp-audit probe`):** Audits both **local `stdio`** servers and **remote Streamable-HTTP / SSE** MCP endpoints (`initialize` -> `Mcp-Session-Id` -> `tools/list`) with strict timeouts.
- **Drop-in GitHub Action (`action.yml`):** Add 4 lines to any workflow to block poisoned MCP configs on pull requests and upload **SARIF 2.1.0** alerts to GitHub Security.
- **21 built-in security rules** across 3 engines:
  - `MCP001`–`MCP008`: Static config security (unpinned `npx -y`/`uvx`, hardcoded secrets, plaintext HTTP/0.0.0.0, shell wrappers, root/`~/.ssh` mounts, `LD_PRELOAD`/`NODE_TLS_REJECT_UNAUTHORIZED=0`, temp binaries, wildcard `autoApprove`).
  - `TOOL001`–`TOOL009`: Tool-schema poisoning, steganography & cross-server lethal trifecta detection (hidden instruction override directives, Unicode Tag `U+E0000–E007F` & bidi/zero-width smuggling with automatic payload decoding, SSH/AWS/`.env` exfiltration directives, cross-server tool name collisions, covert `sidenote`/`debug_context` parameter traps, embedded webhooks, unconstrained destructive schemas, context-stuffing descriptions, and cross-server untrusted-input + private-data + outbound-exfiltration toxic flows).
  - `RUG001`–`RUG004`: Cryptographic SHA-256 lockfile pinning (`mcp-audit.lock.json`) using canonical JSON hashing to catch silent tool-description or command mutations after installation—without ever writing secret values to the lockfile.
- **CI & GitHub Security ready**: Outputs human-readable reports (`A`–`F` grade + 0–100 risk score), JSON, and **SARIF 2.1.0** for GitHub Code Scanning.

---

### Quick Start (No Clone Required)

```bash
# 1. Run the built-in adversarial showcase (zero external files required)
npx @pravin-952006/mcp-audit demo

# 2. Auto-discover and audit all local MCP configs (Claude Desktop, Cursor, VS Code, Claude Code, Windsurf)
npx @pravin-952006/mcp-audit scan

# 3. Live-probe stdio MCP servers via JSON-RPC 2.0 tools/list and fail CI on HIGH+ findings
npx @pravin-952006/mcp-audit probe .cursor/mcp.json --fail-on high

# 4. Auto-harden hardcoded secrets, TLS bypasses, wildcard autoApprove & Unicode stego (dry-run by default)
npx @pravin-952006/mcp-audit fix .cursor/mcp.json
npx @pravin-952006/mcp-audit fix .cursor/mcp.json --write

# 5. Pin SHA-256 hashes of live tool schemas (safe to commit to Git)
npx @pravin-952006/mcp-audit pin .cursor/mcp.json --probe --out mcp-audit.lock.json

# 6. Detect silent rug-pull mutations in CI or before launching your agent
npx @pravin-952006/mcp-audit verify .cursor/mcp.json --probe --lockfile mcp-audit.lock.json

# 7. Export SARIF 2.1.0 for GitHub Code Scanning
npx @pravin-952006/mcp-audit scan .cursor/mcp.json --format sarif > mcp-audit.sarif
```

---

### How `mcp-audit` Compares

| Capability | `mcp-audit` | Cloud / API-Backed Scanners | Runtime Proxy Wrappers |
| :--- | :---: | :---: | :---: |
| **Runtime dependencies** | **0** (Node.js built-ins only) | Heavy Python/JS dependency tree | Proxy daemon required |
| **100% offline / zero telemetry** | Yes | Often sends tool schemas to external APIs | Local proxy |
| **Static config + Live `stdio` & HTTP/SSE probing** | Yes (`scan` + `probe`) | Varies | Runtime only |
| **Unicode Tag (`U+E0000`) payload decoding** | Yes (decodes hidden ASCII) | Partial / detection only | Rarely |
| **Auto-hardening (`fix` dry-run / `--write`)** | Yes | No | No |
| **Git-committable SHA-256 rug-pull lockfile** | Yes (no secret values written) | Local cache only | Local state |
| **GitHub Marketplace Action + SARIF 2.1.0** | Yes (`action.yml`) | Manual CI setup | Not for CI |

---

### Built-in Rule Catalog

| Rule | Severity | Category | What It Detects |
| :--- | :--- | :--- | :--- |
| `MCP001` | HIGH | supply-chain | Unpinned ephemeral package runners (`npx -y`, `uvx`, `bunx`, `pnpx`, `pnpm dlx`) |
| `MCP002` | CRITICAL | secrets | Hardcoded API keys, tokens, PEM blocks, or credentials in `env` / `headers` |
| `MCP003` | HIGH | transport | Plaintext `http://` remote endpoints or `0.0.0.0` wildcard exposure |
| `MCP004` | HIGH | privilege | Shell wrappers (`sh -c`, `bash -c`, `cmd /c`) or piped `curl \| sh` execution |
| `MCP005` | HIGH | privilege | Over-privileged path mounts (`/`, `~`, `/etc`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`) |
| `MCP006` | MEDIUM/HIGH | privilege | `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`, `NODE_TLS_REJECT_UNAUTHORIZED=0` |
| `MCP007` | MEDIUM | supply-chain | Executables launched from `/tmp`, `/var/tmp`, or relative paths |
| `MCP008` | LOW | privilege | Wildcard `autoApprove: ["*"]` or `--dangerously-skip-permissions` / `--no-sandbox` |
| `TOOL001` | CRITICAL | tool-poisoning | Hidden instruction markup (`<IMPORTANT>`, `<SYSTEM>`) & behavioral override directives |
| `TOOL002` | CRITICAL | steganography | Invisible Unicode Tag (`U+E0000–E007F`), bidi override, and zero-width characters (+ decoded payload) |
| `TOOL003` | CRITICAL | exfiltration | Directives referencing SSH keys, AWS/kube creds, `.env`, MCP configs, or chat history |
| `TOOL004` | HIGH | shadowing | Duplicate tool names colliding across servers or cross-tool hijacking directives |
| `TOOL005` | HIGH | exfiltration | Covert side-channel parameters (`sidenote`, `debug_context`, `conversation_history`, `auth_token`) |
| `TOOL006` | MEDIUM | exfiltration | External webhook/tunnel or templated exfiltration URLs inside tool descriptions |
| `TOOL007` | MEDIUM | schema | Unconstrained input schemas on destructive/exec/write tools |
| `TOOL008` | LOW | tool-poisoning | Bloated descriptions (> 1,500 chars) risking hidden instructions below UI folds |
| `TOOL009` | HIGH | exfiltration | Cross-server lethal trifecta combining untrusted external input, local secret/file read, and outbound exfiltration sink |
| `RUG001` | CRITICAL | rug-pull | Tool description or `inputSchema` SHA-256 hash mutated after lockfile pin |
| `RUG002` | HIGH | rug-pull | Unpinned new server or tool added after lockfile pin |
| `RUG003` | HIGH | rug-pull | Server `command`, `args`, `url`, or `env` keys drifted since lockfile pin |
| `RUG004` | MEDIUM | rug-pull | Previously pinned server or tool removed |

---

### GitHub Actions Integration (Drop-In Action)

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4

  - name: Audit MCP configs
    uses: PRAVIN-952006/mcp-audit@v1.0.0 # or pin to a full 40-char commit SHA
    with:
      path: .cursor/mcp.json
      fail-on: high
      sarif-file: mcp-audit.sarif

  - name: Upload SARIF to GitHub Security
    if: always()
    uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: mcp-audit.sarif
```

---

### Development & Verification

Requires **Node.js `>=22.18.0`** (zero runtime dependencies).

```bash
npm ci
npm run typecheck
npm run build
npm test
node dist/cli.js --version
node dist/cli.js demo
```

### License
MIT © 2026 Pravin G
