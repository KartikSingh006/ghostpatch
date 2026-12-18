# GhostPatch

[![npm version](https://img.shields.io/npm/v/ghostpatch-cli.svg)](https://www.npmjs.com/package/ghostpatch-cli)
[![npm downloads](https://img.shields.io/npm/dm/ghostpatch-cli.svg)](https://www.npmjs.com/package/ghostpatch-cli)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)](https://nodejs.org)

**One command. Cross-engine attack chains. 100% local.**

GhostPatch is a local-first, Apache-2.0 security orchestrator CLI that runs its built-in scanner alongside **Gitleaks**, **Trivy**, and **Semgrep** in parallel, correlates isolated findings into **multi-step attack chains**, and applies safe local auto-patches for JS/TS projects—without your code ever leaving your machine.

[Website](https://ghostpatch.vercel.app) · [npm](https://www.npmjs.com/package/ghostpatch-cli) · [Issues](https://github.com/KartikSingh006/ghostpatch/issues)

---

## Quick Start

```bash
npx ghostpatch-cli@latest .
