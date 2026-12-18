# GhostPatch

[![npm version](https://img.shields.io/npm/v/ghostpatch-cli.svg)](https://www.npmjs.com/package/ghostpatch-cli)
[![npm downloads](https://img.shields.io/npm/dm/ghostpatch-cli.svg)](https://www.npmjs.com/package/ghostpatch-cli)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)](https://nodejs.org)

**One command. Cross-engine attack chains. 100% local.**

GhostPatch is a local-first, Apache-2.0 security orchestrator CLI that runs its built-in scanner alongside **Gitleaks**, **Trivy**, and **Semgrep** in parallel, correlates isolated findings into **multi-step attack chains**, and applies safe local auto-patches for JS/TS projects—without your code ever leaving your machine.

[Website](https://ghostpatch-ten.vercel.app) · [npm](https://www.npmjs.com/package/ghostpatch-cli) · [Issues](https://github.com/KartikSingh006/ghostpatch/issues)

---

## Quick Start

```bash
npx ghostpatch-cli@latest .
```

Example output:

```text
ghostpatch v0.1.1 - universal local-first attack-chain orchestrator
Target: C:\projects\my-app

✓ Ran native - linked 6 finding(s) into 4 attack chain(s).

Attack Chain Summary
Engines: native · gitleaks · trivy · semgrep
Scanned: 15 JS/TS file(s), 6 route(s)
Chains:  4 chain(s) (1 multi-step) linked from 6 finding(s)
Risk:    3 CRITICAL | 1 HIGH | 0 MEDIUM | 0 LOW

┌───────────┬───────────┬──────────────────┬────────────────────────┬──────────────────────────────────────┬────────────────────────────────────────────┐
│ ID        │ Severity  │ Rules            │ Target                 │ Attack Chain                         │ Fix Link                                   │
├───────────┼───────────┼──────────────────┼────────────────────────┼──────────────────────────────────────┼────────────────────────────────────────────┤
│ CHAIN-001 │ CRITICAL* │ GP-101 -> GP-102 │ POST /api/preview      │ Unauthenticated SSRF Chain           │ https://ghostpatch.vercel.app/fixes/GP-101 │
│ CHAIN-002 │ CRITICAL  │ GP-103           │ lib/db.ts:57           │ Raw SQL Query Injection              │ https://ghostpatch.vercel.app/fixes/GP-103 │
│ CHAIN-003 │ CRITICAL  │ GP-104           │ GET /api/orders/search │ Hardcoded Secret or Credential       │ https://ghostpatch.vercel.app/fixes/GP-104 │
│ CHAIN-004 │ HIGH      │ GP-101           │ GET /api/admin/export  │ Missing Authentication Check         │ https://ghostpatch.vercel.app/fixes/GP-101 │
└───────────┴───────────┴──────────────────┴────────────────────────┴──────────────────────────────────────┴────────────────────────────────────────────┘
```

---

## The Problem

Running security checks across a modern codebase usually means:

- Installing and updating multiple separate CLIs (Semgrep, Gitleaks, Trivy)
- Reading hundreds of isolated, noisy warnings across different JSON schemas
- Missing how two isolated bugs combine into a **real multi-step exploit** (e.g., an unauthenticated route calling an unvalidated outbound URL or raw SQL query)

**GhostPatch** runs available engines in parallel, normalizes and deduplicates the output, and links related vulnerabilities into prioritized **attack chains**.

---

## Installation

```bash
# Zero-install (recommended)
npx ghostpatch-cli@latest .

# Global install
npm install -g ghostpatch-cli
ghostpatch .
```

---

## Usage

```bash
# Scan current directory (default command)
npx ghostpatch-cli@latest .

# Explicit scan command on a specific path
ghostpatch scan ./src

# Apply safe deterministic patches on JS/TS files (GP-101 to GP-104)
ghostpatch scan . --fix

# Check which external engines are installed on your system
ghostpatch --check-deps

# Show version / help
ghostpatch --version
ghostpatch --help
```

---

## What Gets Scanned

GhostPatch works out of the box using its built-in native engine, and automatically unlocks deeper polyglot coverage whenever external binaries are installed on your `PATH` (or in `~/.ghostpatch/bin/`).

| Engine | Coverage | What It Finds |
| :--- | :--- | :--- |
| **GhostPatch Native** | Built-in (zero-dependency) | Route mapping, JS/TS attack chains (`GP-101`–`GP-104`), safe local `--fix` patching |
| **Gitleaks** | Any repo / language | Hardcoded API keys, tokens, credentials, private keys |
| **Trivy** | Deps, Docker, Terraform, IaC | Known CVEs, container & infrastructure misconfigurations |
| **Semgrep** | 30+ languages | SQLi, SSRF, XSS, command injection, and SAST patterns |

> If external engines aren't installed, GhostPatch gracefully falls back to its built-in native scanner with zero errors.

---

## Rule Reference & Quick Fixes

| Rule ID | Category | Auto-Patch (`--fix`) | Docs |
| :--- | :--- | :--- | :--- |
| `GP-101` | Missing Auth on Route | JS/TS only | [Fix Guide](https://ghostpatch.vercel.app/fixes/GP-101) |
| `GP-102` | Unvalidated Outbound Request (SSRF) | JS/TS only | [Fix Guide](https://ghostpatch.vercel.app/fixes/GP-102) |
| `GP-103` | Raw SQL Query Injection | JS/TS only | [Fix Guide](https://ghostpatch.vercel.app/fixes/GP-103) |
| `GP-104` | Hardcoded Secret / Credential | JS/TS only | [Fix Guide](https://ghostpatch.vercel.app/fixes/GP-104) |

For non-JS/TS files and external-engine findings (Semgrep, Gitleaks, Trivy), GhostPatch outputs remediation guidance and direct docs/CVE links without modifying your source files.

---

## How It Works

```text
ghostpatch .
  │
  ├─ detect external engines (gitleaks, trivy, semgrep)
  ├─ run native + installed engines in parallel
  ├─ normalize outputs -> NormalizedFinding[]
  ├─ deduplicate overlapping hits (preserving corroboration)
  ├─ correlate route, file & service findings -> AttackChain[]
  └─ print terminal summary table (+ optional JS/TS --fix patches)
```

---

## Development

```bash
git clone https://github.com/KartikSingh006/ghostpatch.git
cd ghostpatch
npm install
npm run build
npm test
```

---

## Roadmap

- [x] Native JS/TS scanner & attack-chain correlator (`GP-101`–`GP-104`)
- [x] Safe deterministic `--fix` patching for JS/TS
- [x] Parallel orchestration for Gitleaks, Trivy & Semgrep
- [x] Unified normalization, deduplication & cross-engine chaining
- [x] `--check-deps` diagnostics & graceful fallback
- [ ] Auto-download & cache external binaries to `~/.ghostpatch/bin/`
- [ ] Markdown, JSON & CI (`--ci`) exit-code output modes
- [ ] Baseline suppressions (`.ghostpatchignore`)
- [ ] GitHub Action

---

## License

Apache 2.0 © [Kartik Singh](https://github.com/KartikSingh006)

Built with Gitleaks · Trivy · Semgrep

If GhostPatch caught a chain in your codebase, consider giving it a ⭐ on GitHub.
