import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mapApp } from '../src/scanner/mapApp.js';
import {
  buildEngineArgs,
  detectExternalEngines,
  runExternalScanners,
  type EngineStatus,
} from '../src/scanner/externalScanners.js';
import {
  deduplicateFindings,
  normalizeAllFindings,
  normalizeGitleaksOutput,
  normalizeSemgrepOutput,
  normalizeTrivyOutput,
} from '../src/scanner/normalize.js';
import { buildChainGraph } from '../src/analyzer/chainGraph.js';
import { formatDepsStatus, formatTerminalReport } from '../src/reporter/terminal.js';
import { collectManualRemediations, generatePatches } from '../src/reporter/patch.js';

const tempDirs: string[] = [];

function createTempDir(files: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), 'ghostpatch-polyglot-test-'));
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

const MOCK_GITLEAKS_JSON = [
  {
    RuleID: 'openai-api-key',
    Description: 'OpenAI API Key',
    StartLine: 9,
    StartColumn: 24,
    File: 'server.js',
    Match: "OPENAI_API_KEY = 'sk-proj-demo1234567890abcdef1234567890'",
    Secret: 'sk-proj-demo1234567890abcdef1234567890',
  },
  {
    RuleID: 'aws-access-token',
    Description: 'AWS Access Key ID',
    StartLine: 4,
    StartColumn: 12,
    File: 'config.py',
    Match: 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
    Secret: 'AKIAIOSFODNN7EXAMPLE',
  },
];

const MOCK_TRIVY_JSON = {
  Results: [
    {
      Target: 'requirements.txt',
      Vulnerabilities: [
        {
          VulnerabilityID: 'CVE-2024-34064',
          PkgName: 'jinja2',
          InstalledVersion: '3.1.3',
          FixedVersion: '3.1.4',
          Severity: 'HIGH',
          Title: 'Jinja2 XSS via xmlattr filter',
          PrimaryURL: 'https://avd.aquasec.com/nvd/cve-2024-34064',
        },
        {
          VulnerabilityID: 'CVE-2024-35195',
          PkgName: 'requests',
          InstalledVersion: '2.31.0',
          FixedVersion: '2.32.0',
          Severity: 'MEDIUM',
          Title: 'Requests Session verify=False reuse',
          PrimaryURL: 'https://avd.aquasec.com/nvd/cve-2024-35195',
        },
      ],
    },
    {
      Target: 'config.py',
      Secrets: [
        {
          RuleID: 'aws-access-key-id',
          Severity: 'CRITICAL',
          Title: 'AWS Access Key ID',
          StartLine: 4,
          Match: 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
        },
      ],
    },
  ],
};

const MOCK_SEMGREP_JSON = {
  results: [
    {
      check_id: 'python.flask.security.injection.sql-injection',
      path: 'api/orders.py',
      start: { line: 14, col: 5 },
      extra: {
        message: 'Unsanitized user input concatenated into raw SQL query.',
        severity: 'ERROR',
        lines: 'cursor.execute(f"SELECT * FROM orders WHERE id = {order_id}")',
        metadata: {
          cwe: ['CWE-89: SQL Injection'],
          references: ['https://semgrep.dev/r/python.flask.security.injection.sql-injection'],
        },
      },
    },
    {
      check_id: 'javascript.express.security.audit.sqli',
      path: 'server.js',
      start: { line: 25, col: 3 },
      extra: {
        message: 'Raw SQL string interpolation in Express route.',
        severity: 'ERROR',
        lines: 'const rows = await db.query(`SELECT id FROM users WHERE id = ${req.params.id}`);',
        metadata: {
          cwe: ['CWE-89'],
        },
      },
    },
  ],
};

describe('externalScanners orchestrator', () => {
  it('checks ~/.ghostpatch/bin and PATH and gracefully falls back when missing', async () => {
    const emptyCache = createTempDir();
    const emptyPath = createTempDir();

    const statuses = detectExternalEngines({ cacheDir: emptyCache, envPath: emptyPath });
    expect(statuses).toHaveLength(3);
    expect(statuses.every((s) => !s.installed)).toBe(true);

    const depsOutput = formatDepsStatus(statuses);
    expect(depsOutput).toContain('native');
    expect(depsOutput).toContain('gitleaks');
    expect(depsOutput).toContain('trivy');
    expect(depsOutput).toContain('semgrep');
    expect(depsOutput).toContain('falls back');

    const batch = await runExternalScanners(emptyCache, { engineStatuses: statuses });
    expect(batch.enginesRan).toEqual([]);
    expect(batch.results).toEqual([]);
  });

  it('discovers cached binaries in ~/.ghostpatch/bin and runs installed engines in parallel', async () => {
    const binName = process.platform === 'win32' ? 'gitleaks.exe' : 'gitleaks';
    const fakeCache = createTempDir({ [binName]: '' });
    const emptyPath = createTempDir();

    const statuses = detectExternalEngines({ cacheDir: fakeCache, envPath: emptyPath });
    const gitleaksStatus = statuses.find((s) => s.engine === 'gitleaks');
    expect(gitleaksStatus?.installed).toBe(true);
    expect(gitleaksStatus?.source).toBe('cache');

    const mockStatuses: EngineStatus[] = [
      { engine: 'gitleaks', installed: true, binaryPath: '/bin/gitleaks', source: 'path', installHint: '' },
      { engine: 'trivy', installed: true, binaryPath: '/bin/trivy', source: 'path', installHint: '' },
      { engine: 'semgrep', installed: true, binaryPath: '/bin/semgrep', source: 'path', installHint: '' },
    ];

    const execMock = vi.fn(async (binary: string) => {
      if (binary.includes('gitleaks')) {
        return { stdout: JSON.stringify(MOCK_GITLEAKS_JSON), stderr: '', exitCode: 1 };
      }
      if (binary.includes('trivy')) {
        return { stdout: JSON.stringify(MOCK_TRIVY_JSON), stderr: '', exitCode: 0 };
      }
      return { stdout: JSON.stringify(MOCK_SEMGREP_JSON), stderr: '', exitCode: 1 };
    });

    const targetDir = createTempDir();
    const batch = await runExternalScanners(targetDir, {
      engineStatuses: mockStatuses,
      execCommand: execMock,
    });

    expect(batch.enginesRan).toEqual(['gitleaks', 'trivy', 'semgrep']);
    expect(execMock).toHaveBeenCalledTimes(3);
    expect(buildEngineArgs('trivy', targetDir)).toContain('--format');
    expect(buildEngineArgs('semgrep', targetDir)).toContain('--config=auto');
    expect(buildEngineArgs('gitleaks', targetDir)).toContain('--no-git');
  });
});

describe('unified normalizer and deduplicator', () => {
  it('normalizes Gitleaks, Trivy, and Semgrep JSON into the shared schema and deduplicates overlapping hits', () => {
    const root = createTempDir({
      'server.js': `import express from 'express';
const app = express();

// line 4
// line 5
// line 6
// line 7
// line 8
const OPENAI_API_KEY = 'sk-proj-demo1234567890abcdef1234567890';
// line 10
// line 11
// line 12
// line 13
// line 14
// line 15
// line 16
// line 17
// line 18
// line 19
// line 20
// line 21
// line 22
// line 23
app.get('/api/users/:id', async (req, res) => {
  const rows = await db.query(\`SELECT id FROM users WHERE id = \${req.params.id}\`);
  res.json(rows);
});
`,
    });

    const appMap = mapApp(root);

    const gitleaksFindings = normalizeGitleaksOutput(MOCK_GITLEAKS_JSON, root, appMap.routes);
    expect(gitleaksFindings).toHaveLength(2);
    expect(gitleaksFindings[0].source).toBe('gitleaks');
    expect(gitleaksFindings[0].docsUrl).toBe('https://ghostpatch.vercel.app/fixes/GP-104');
    // Raw secret value should be masked in snippet
    expect(gitleaksFindings[0].snippet).not.toContain('sk-proj-demo1234567890abcdef1234567890');

    const trivyFindings = normalizeTrivyOutput(MOCK_TRIVY_JSON, root, appMap.routes);
    expect(trivyFindings).toHaveLength(3);
    const cveFinding = trivyFindings.find((f) => f.ruleId === 'CVE-2024-34064');
    expect(cveFinding?.docsUrl).toBe('https://avd.aquasec.com/nvd/cve-2024-34064');
    expect(cveFinding?.remediation).toContain('Upgrade jinja2 from 3.1.3 to 3.1.4');

    const semgrepFindings = normalizeSemgrepOutput(MOCK_SEMGREP_JSON, root, appMap.routes);
    expect(semgrepFindings).toHaveLength(2);
    expect(semgrepFindings[0].category).toBe('injection');
    expect(semgrepFindings[0].severity).toBe('CRITICAL');
    // Semgrep hit on server.js:25 should be enriched with the Express route from AppMap
    expect(semgrepFindings[1].route?.path).toBe('/api/users/:id');

    const combined = normalizeAllFindings(appMap, [
      { engine: 'gitleaks', ran: true, exitCode: 1, rawOutput: MOCK_GITLEAKS_JSON },
      { engine: 'trivy', ran: true, exitCode: 0, rawOutput: MOCK_TRIVY_JSON },
      { engine: 'semgrep', ran: true, exitCode: 1, rawOutput: MOCK_SEMGREP_JSON },
    ]);

    // Verify deduplication:
    // 1. server.js:9 native GP-104 + gitleaks openai-api-key -> 1 finding (native kept, corroborated by gitleaks)
    const serverSecretHits = combined.filter((f) => f.file === 'server.js' && f.line === 9);
    expect(serverSecretHits).toHaveLength(1);
    expect(serverSecretHits[0].source).toBe('native');
    expect(serverSecretHits[0].alsoDetectedBy).toContain('gitleaks');

    // 2. server.js:25 native GP-103 + semgrep sqli -> 1 finding (native kept, corroborated by semgrep)
    const serverSqliHits = combined.filter((f) => f.file === 'server.js' && f.line === 25);
    expect(serverSqliHits).toHaveLength(1);
    expect(serverSqliHits[0].source).toBe('native');
    expect(serverSqliHits[0].alsoDetectedBy).toContain('semgrep');

    // 3. config.py:4 gitleaks + trivy secret -> 1 finding
    const pySecretHits = combined.filter((f) => f.file === 'config.py' && f.line === 4);
    expect(pySecretHits).toHaveLength(1);
    expect(pySecretHits[0].alsoDetectedBy).toHaveLength(1);

    // 4. Both distinct Trivy CVEs on requirements.txt remain separate
    const trivyCves = combined.filter((f) => f.category === 'cve');
    expect(trivyCves).toHaveLength(2);

    // Direct deduplicateFindings idempotency
    expect(deduplicateFindings(combined)).toHaveLength(combined.length);
  });
});

describe('cross-engine attack chaining, reporting, and safe --fix scoping', () => {
  it('links Trivy CVE + Semgrep SQLi + Gitleaks secret in a polyglot Python repo into a unified CRITICAL* chain', () => {
    const root = createTempDir({
      'requirements.txt': 'jinja2==3.1.3\nrequests==2.31.0\n',
      'config.py': 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n',
      'api/orders.py': 'def get_order(order_id):\n  return order_id\n',
    });

    const appMap = mapApp(root);
    // Native JS/TS scanner finds 0 files in a pure Python repo, and doesn't crash
    expect(appMap.summary.totalFiles).toBe(0);

    const normalized = normalizeAllFindings(appMap, [
      {
        engine: 'gitleaks',
        ran: true,
        exitCode: 1,
        rawOutput: [MOCK_GITLEAKS_JSON[1]],
      },
      {
        engine: 'trivy',
        ran: true,
        exitCode: 0,
        rawOutput: { Results: [MOCK_TRIVY_JSON.Results[0]] },
      },
      {
        engine: 'semgrep',
        ran: true,
        exitCode: 1,
        rawOutput: { results: [MOCK_SEMGREP_JSON.results[0]] },
      },
    ]);

    const report = buildChainGraph(appMap, {
      findings: normalized,
      engines: ['native', 'gitleaks', 'trivy', 'semgrep'],
    });

    expect(report.engines).toEqual(['native', 'gitleaks', 'trivy', 'semgrep']);
    expect(report.totalChains).toBe(1);
    expect(report.multiStepChains).toBe(1);

    const chain = report.chains[0];
    expect(chain.scope).toBe('service');
    expect(chain.severity).toBe('CRITICAL');
    expect(chain.escalated).toBe(true);
    expect(chain.engines).toEqual(expect.arrayContaining(['semgrep', 'trivy', 'gitleaks']));
    expect(chain.docsUrls).toContain('https://avd.aquasec.com/nvd/cve-2024-34064');
    expect(chain.docsUrls).toContain('https://ghostpatch.vercel.app/fixes/GP-104');

    // Terminal output displays engines list, summary table, and clickable CVE + GhostPatch links
    const rendered = formatTerminalReport(report, { fixMode: false, targetArg: root });
    expect(rendered).toContain('Engines:');
    expect(rendered).toContain('native');
    expect(rendered).toContain('gitleaks');
    expect(rendered).toContain('trivy');
    expect(rendered).toContain('semgrep');
    expect(rendered).toContain('CRITICAL*');
    expect(rendered).toContain('https://avd.aquasec.com/nvd/cve-2024-34064');

    // --fix must NEVER mutate Python or lockfiles; all external findings go to manual remediations
    const patches = generatePatches(report);
    expect(patches).toHaveLength(0);

    const manual = collectManualRemediations(report);
    expect(manual).toHaveLength(4);
    expect(manual.some((m) => m.ruleId === 'CVE-2024-34064' && m.remediation.includes('3.1.4'))).toBe(true);
  });
});
