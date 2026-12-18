import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { mapApp } from '../src/scanner/mapApp.js';
import { buildChainGraph } from '../src/analyzer/chainGraph.js';
import { formatTerminalReport } from '../src/reporter/terminal.js';
import { applyPatches, generatePatches } from '../src/reporter/patch.js';

const tempDirs: string[] = [];

function createTempApp(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'ghostpatch-pipeline-test-'));
  tempDirs.push(dir);

  for (const [relPath, content] of Object.entries(files)) {
    const fullPath = join(dir, relPath);
    mkdirSync(join(fullPath, '..'), { recursive: true });
    writeFileSync(fullPath, content, 'utf8');
  }

  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('chainGraph analyzer', () => {
  it('connects findings inside the same route and file into unified Attack Chains', () => {
    const root = createTempApp({
      'src/server.ts': `
import express from 'express';
import axios from 'axios';

const app = express();
const OPENAI_API_KEY = 'sk-proj-1234567890abcdef1234567890abcdef';

app.get('/api/users/:id', async (req, res) => {
  const rows = await db.query(\`SELECT * FROM users WHERE id = \${req.params.id}\`);
  res.json(rows);
});

app.post('/api/proxy', async (req, res) => {
  const r1 = await fetch(req.body.url);
  const r2 = await axios.get(req.body.backupUrl);
  res.json({ r1: r1.status, r2: r2.status });
});
`,
    });

    const appMap = mapApp(root);
    const report = buildChainGraph(appMap);

    // 6 raw findings (1 GP-104, 2 GP-101, 1 GP-103, 2 GP-102) collapse into 3 chains
    expect(report.totalFindings).toBe(6);
    expect(report.totalChains).toBe(3);
    expect(report.multiStepChains).toBe(2);

    const sqliChain = report.chains.find((c) => c.route?.path === '/api/users/:id');
    expect(sqliChain).toBeDefined();
    expect(sqliChain?.title).toBe('Unauthenticated SQL Injection Chain');
    expect(sqliChain?.severity).toBe('CRITICAL');
    expect(sqliChain?.ruleIds).toEqual(['GP-101', 'GP-103']);
    expect(sqliChain?.edges).toHaveLength(1);
    expect(sqliChain?.nodes.map((n) => n.stage)).toEqual(['entry', 'exploit']);

    const ssrfChain = report.chains.find((c) => c.route?.path === '/api/proxy');
    expect(ssrfChain).toBeDefined();
    expect(ssrfChain?.title).toBe('Unauthenticated SSRF Chain');
    // Escalated from HIGH (GP-101 + GP-102) to CRITICAL
    expect(ssrfChain?.severity).toBe('CRITICAL');
    expect(ssrfChain?.escalated).toBe(true);
    expect(ssrfChain?.ruleIds).toEqual(['GP-101', 'GP-102']);
    expect(ssrfChain?.edges).toHaveLength(2);

    const secretChain = report.chains.find((c) => c.scope === 'file');
    expect(secretChain).toBeDefined();
    expect(secretChain?.ruleIds).toEqual(['GP-104']);
    expect(secretChain?.primaryDocsUrl).toBe('https://ghostpatch.vercel.app/fixes/GP-104');
  });
});

describe('terminal reporter', () => {
  it('renders a summary table with chain IDs, rules, and fix links', () => {
    const root = createTempApp({
      'app/api/fetch/route.ts': `
import { NextResponse } from 'next/server';

export async function POST(request: Request) {
  const { url } = await request.json();
  const res = await fetch(url);
  return NextResponse.json({ status: res.status });
}
`,
    });

    const report = buildChainGraph(mapApp(root));
    const output = formatTerminalReport(report, { fixMode: false, targetArg: root });

    expect(output).toContain('Attack Chain Summary');
    expect(output).toContain('CHAIN-001');
    expect(output).toContain('GP-101 -> GP-102');
    expect(output).toContain('POST /api/fetch');
    expect(output).toContain('https://ghostpatch.vercel.app/fixes/GP-101');
    expect(output).toContain('https://ghostpatch.vercel.app/fixes/GP-102');
    expect(output).toContain('--fix');
  });
});

describe('local patcher', () => {
  it('generates unified diffs and applies local fixes that resolve all detected issues on re-scan', () => {
    const root = createTempApp({
      'src/server.ts': `import express from 'express';
import axios from 'axios';

const app = express();
const OPENAI_API_KEY = 'sk-proj-1234567890abcdef1234567890abcdef';

app.get('/api/users/:id', async (req, res) => {
  const rows = await db.query(\`SELECT * FROM users WHERE id = \${req.params.id}\`);
  res.json(rows);
});

app.post('/api/proxy', async (req, res) => {
  const r1 = await fetch(req.body.url);
  const r2 = await axios.get(req.body.backupUrl);
  res.json({ r1: r1.status, r2: r2.status });
});
`,
      'pages/api/export.js': `export default async function handler(req, res) {
  const query = "SELECT * FROM orders WHERE customer = '" + req.query.customer + "'";
  const rows = await db.query(query);
  res.status(200).json(rows);
}
`,
    });

    const initialReport = buildChainGraph(mapApp(root));
    expect(initialReport.totalFindings).toBe(8);

    const patches = generatePatches(initialReport);
    expect(patches).toHaveLength(2);

    // Unified diffs should be generated before applying
    for (const patch of patches) {
      expect(patch.unifiedDiff).toContain(`--- a/${patch.file}`);
      expect(patch.unifiedDiff).toContain(`+++ b/${patch.file}`);
      expect(patch.unifiedDiff).toContain('@@ ');
    }

    // Apply local patches to disk
    const applied = applyPatches(patches);
    expect(applied.totalFilesPatched).toBe(2);
    expect(applied.totalChanges).toBe(8);

    const patchedServer = readFileSync(join(root, 'src/server.ts'), 'utf8');
    expect(patchedServer).toContain("process.env.OPENAI_API_KEY ?? ''");
    expect(patchedServer).toContain("db.query('SELECT * FROM users WHERE id = $1', [req.params.id])");
    expect(patchedServer).toContain('assertSafeUrl(req.body.url)');
    expect(patchedServer).toContain('assertSafeUrl(req.body.backupUrl)');
    expect(patchedServer).toContain('if (!req.headers.authorization)');

    const patchedExport = readFileSync(join(root, 'pages/api/export.js'), 'utf8');
    expect(patchedExport).toContain("const query = 'SELECT * FROM orders WHERE customer = $1'; const queryParams = [req.query.customer];");
    expect(patchedExport).toContain('db.query(query, queryParams)');
    expect(patchedExport).toContain('if (!req.headers.authorization)');

    // Re-scanning after applying local patches should report 0 findings!
    const rescanReport = buildChainGraph(mapApp(root));
    expect(rescanReport.totalFindings).toBe(0);
    expect(rescanReport.totalChains).toBe(0);
  });

  it('safely wraps nested fetch() calls like apiUrl(a, b) and new Request(request) without hardcoded api.example.com blocking', () => {
    const root = createTempApp({
      'server/proxy.ts': `import express from 'express';

const app = express();

app.post('/api/forward', requireAuth, async (req, res) => {
  const a = await fetch(apiUrl(req.body.base, req.body.path), { method: 'POST' });
  const b = await fetch(new Request(req.body.url));
  res.json({ a: a.status, b: b.status });
});
`,
    });

    const initialReport = buildChainGraph(mapApp(root));
    expect(initialReport.totalFindings).toBe(2);

    const patches = generatePatches(initialReport);
    expect(patches).toHaveLength(1);

    const patched = patches[0].patchedContent;
    expect(patched).toContain(
      "const a = await fetch(assertSafeUrl(apiUrl(req.body.base, req.body.path)), { method: 'POST' });"
    );
    expect(patched).toContain('const b = await fetch(assertSafeUrl(new Request(req.body.url)));');
    expect(patched).not.toContain('api.example.com');
    expect(patched).toContain('try {');
    expect(patched).toContain('process.env.ALLOWED_HOSTS');

    applyPatches(patches);
    const rescanReport = buildChainGraph(mapApp(root));
    expect(rescanReport.totalFindings).toBe(0);
  });
});
