# GhostPatch

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)](https://nodejs.org)

**One command. Cross-engine attack chains. 100% local.**

GhostPatch is a local-first, Apache-2.0 CLI security orchestrator that scans any codebase, correlates isolated vulnerabilities into **multi-step attack chains**, and proposes safe local patches for JS/TS projects—without your code ever leaving your machine.

## Quick Start

```bash
# Zero-install run
npx ghostpatch-cli@latest .

# Or install globally
npm install -g ghostpatch-cli
ghostpatch scan .
