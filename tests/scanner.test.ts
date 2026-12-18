import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { collectSourceFiles, mapApp } from '../src/scanner/mapApp.js';
import { DOCS_BASE_URL, RULES, getRuleById } from '../src/scanner/rules.js';

const tempDirs: string[] = [];

function createTempProject(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), 'ghostpatch-scan-test-'));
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

describe('scanner rules catalog', () => {
  it('defines GP-101 through GP-104 with severities and ghostpatch docs URLs', () => {
    expect(RULES.map((r) => r.id)).toEqual(['GP-101', 'GP-102', 'GP-103', 'GP-104']);

    for (const rule of RULES) {
      expect(rule.docsUrl).toBe(`${DOCS_BASE_URL}/${rule.id}`);
      expect(rule.docsUrl).toMatch(/^https:\/\/ghostpatch\.vercel\.app\/fixes\/GP-\d{3}$/);
      expect(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']).toContain(rule.severity);
    }

    expect(getRuleById('GP-101').severity).toBe('HIGH');
    expect(getRuleById('GP-103').severity).toBe('CRITICAL');
  });
});

describe('collectSourceFiles', () => {
  it('recursively collects .ts, .js, .tsx, .jsx files and ignores build/generated dirs and minified/workbox bundles', () => {
    const root = createTempProject({
      'src/index.ts': 'export const a = 1;',
      'src/app.js': 'export const b = 2;',
      'src/Page.tsx': 'export const C = () => null;',
      'src/Button.jsx': 'export const D = () => null;',
      'src/types.d.ts': 'export type X = string;',
      'public/vendor.min.js': 'fetch(u);',
      'public/workbox-7f3a12.js': 'fetch(req);',
      'README.md': '# ignore me',
      'node_modules/pkg/index.js': 'const x = 1;',
      'dist/cli.js': 'const y = 2;',
      'dev-dist/sw.js': 'fetch(e.request);',
      'build/bundle.js': 'fetch(u);',
      '.next/server/app.js': 'fetch(u);',
      'out/index.js': 'fetch(u);',
      'coverage/lcov-report/sorter.js': 'fetch(u);',
      '.git/hooks/pre-commit.js': 'const z = 3;',
      '.dart_tool/package_config.js': 'fetch(u);',
      'flutter_build/web/main.dart.js': 'fetch(u);',
      '.flutter-plugins/plugin.js': 'fetch(u);',
    });

    const files = collectSourceFiles(root);
    const relative = files.map((f) => f.slice(root.length + 1).replace(/\\/g, '/'));

    expect(relative).toEqual(['src/app.js', 'src/Button.jsx', 'src/index.ts', 'src/Page.tsx']);
  });
});

describe('mapApp vulnerability and route detection', () => {
  it('detects Express routes, missing auth (GP-101), SSRF (GP-102), raw SQL (GP-103), and secrets (GP-104)', () => {
    const root = createTempProject({
      'src/server.ts': `
import express from 'express';
import axios from 'axios';

const app = express();
const OPENAI_API_KEY = 'sk-proj-1234567890abcdef1234567890abcdef';

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

app.get('/api/users/:id', async (req, res) => {
  const result = await db.query(\`SELECT * FROM users WHERE id = \${req.params.id}\`);
  res.json(result);
});

app.post('/api/proxy', async (req, res) => {
  const upstream = await fetch(req.body.url);
  const alt = await axios.get(req.body.fallbackUrl);
  res.json({ status: upstream.status, alt: alt.status });
});

app.delete('/api/admin/users/:id', requireAuth, async (req, res) => {
  await db.query('DELETE FROM users WHERE id = $1', [req.params.id]);
  res.status(204).end();
});
`,
    });

    const result = mapApp(root);

    expect(result.summary.totalFiles).toBe(1);
    expect(result.routes).toHaveLength(4);

    const healthRoute = result.routes.find((r) => r.path === '/health');
    const usersRoute = result.routes.find((r) => r.path === '/api/users/:id');
    const proxyRoute = result.routes.find((r) => r.path === '/api/proxy');
    const adminRoute = result.routes.find((r) => r.path === '/api/admin/users/:id');

    expect(healthRoute?.hasAuthCheck).toBe(false);
    expect(usersRoute?.hasAuthCheck).toBe(false);
    expect(proxyRoute?.hasAuthCheck).toBe(false);
    expect(adminRoute?.hasAuthCheck).toBe(true);

    const byRule = (id: string) => result.findings.filter((f) => f.ruleId === id);

    // /health is public and /api/admin/users/:id has requireAuth -> only 2 GP-101 findings
    expect(byRule('GP-101').map((f) => f.route?.path)).toEqual(['/api/users/:id', '/api/proxy']);

    // fetch(req.body.url) and axios.get(req.body.fallbackUrl)
    expect(byRule('GP-102')).toHaveLength(2);
    expect(byRule('GP-102')[0].route?.path).toBe('/api/proxy');

    // raw SQL interpolation only (parameterized DELETE should not trigger)
    expect(byRule('GP-103')).toHaveLength(1);
    expect(byRule('GP-103')[0].route?.path).toBe('/api/users/:id');

    // hardcoded OpenAI key
    expect(byRule('GP-104')).toHaveLength(1);
    expect(byRule('GP-104')[0].docsUrl).toBe('https://ghostpatch.vercel.app/fixes/GP-104');
  });

  it('detects Next.js App Router and Pages API routes with and without auth checks', () => {
    const root = createTempProject({
      'app/api/reports/route.ts': `
import { NextResponse } from 'next/server';

export async function POST(request: Request) {
  const { targetUrl } = await request.json();
  const res = await fetch(targetUrl);
  return NextResponse.json({ status: res.status });
}
`,
      'app/api/profile/route.ts': `
import { NextResponse } from 'next/server';
import { getServerSession } from 'next-auth';

export async function GET() {
  const session = await getServerSession();
  if (!session) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  const data = await fetch('https://api.example.com/static-profile');
  return NextResponse.json(await data.json());
}
`,
      'pages/api/export.js': `
export default async function handler(req, res) {
  const query = "SELECT * FROM orders WHERE customer = '" + req.query.customer + "'";
  const rows = await db.query(query);
  res.status(200).json(rows);
}
`,
    });

    const result = mapApp(root);

    expect(result.routes).toHaveLength(3);

    const reportsRoute = result.routes.find((r) => r.path === '/api/reports');
    const profileRoute = result.routes.find((r) => r.path === '/api/profile');
    const exportRoute = result.routes.find((r) => r.path === '/api/export');

    expect(reportsRoute?.framework).toBe('nextjs-app');
    expect(reportsRoute?.method).toBe('POST');
    expect(reportsRoute?.hasAuthCheck).toBe(false);

    expect(profileRoute?.framework).toBe('nextjs-app');
    expect(profileRoute?.hasAuthCheck).toBe(true);

    expect(exportRoute?.framework).toBe('nextjs-pages');
    expect(exportRoute?.hasAuthCheck).toBe(false);

    // /api/profile has auth and static fetch -> zero findings in that file
    const profileFindings = result.findings.filter((f) => f.file.includes('profile'));
    expect(profileFindings).toHaveLength(0);

    // /api/reports has GP-101 + GP-102
    const reportsRuleIds = result.findings
      .filter((f) => f.file.includes('reports'))
      .map((f) => f.ruleId);
    expect(reportsRuleIds).toEqual(['GP-101', 'GP-102']);

    // /api/export has GP-101 + GP-103
    const exportRuleIds = result.findings
      .filter((f) => f.file.includes('export'))
      .map((f) => f.ruleId);
    expect(exportRuleIds).toEqual(['GP-101', 'GP-103']);
  });

  it('ignores comments, placeholders, and allowlisted outbound URLs', () => {
    const root = createTempProject({
      'src/safe.ts': `
// const API_KEY = 'sk-proj-1234567890abcdef1234567890abcdef';
/* db.query(\`SELECT * FROM users WHERE id = \${id}\`); */
const DB_PASSWORD = 'changeme';
const ALLOWED_HOSTS = new Set(['api.github.com']);

export async function fetchGitHub(url: string) {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) throw new Error('Blocked');
  return fetch(parsed.toString());
}
`,
    });

    const result = mapApp(root);
    expect(result.findings).toHaveLength(0);
  });

  it('handles regex literals containing quotes without breaking comment stripping', () => {
    const root = createTempProject({
      'src/parser.ts': `
const re = /['"\`]/g;
// fetch(userControlledUrl)
// axios.get(dynamicTarget)
export function clean(s: string) {
  return s.replace(re, '');
}
`,
    });

    const result = mapApp(root);
    expect(result.findings).toHaveLength(0);
  });

  it('excludes browser/React client-side fetch() from GP-102 while flagging server-side SSRF', () => {
    const root = createTempProject({
      'src/context/AuthContext.tsx': `
export function useAuth() {
  const login = (path: string) => fetch(apiUrl(path));
  return { login };
}
`,
      'src/pages/Dashboard.tsx': `
export function Dashboard({ endpoint }: { endpoint: string }) {
  void fetch(endpoint);
  return null;
}
`,
      'src/services/api.ts': `
export async function apiFetch(path: string) {
  return fetch(apiUrl(path));
}
`,
      'server/routes/proxy.ts': `
import express from 'express';
const router = express.Router();

router.post('/fetch', requireAuth, async (req, res) => {
  const safe = await fetch(assertSafePartnerUrl(req.body.safeUrl));
  const staticRes = await fetch('https://api.github.com/zen');
  const unsafe = await fetch(req.body.targetUrl);
  res.json({ safe: safe.status, staticRes: staticRes.status, unsafe: unsafe.status });
});
`,
    });

    const result = mapApp(root);
    const ssrfFindings = result.findings.filter((f) => f.ruleId === 'GP-102');

    // Only req.body.targetUrl in server/routes/proxy.ts should be flagged
    expect(ssrfFindings).toHaveLength(1);
    expect(ssrfFindings[0].file).toBe('server/routes/proxy.ts');
    expect(ssrfFindings[0].snippet).toContain('req.body.targetUrl');
  });

  it('ignores public/asset/wildcard routes and recognizes auth middleware across inline, prefix, and mounted routers', () => {
    const root = createTempProject({
      'server/routes/admin.ts': `
import express from 'express';
const adminRouter = express.Router();

adminRouter.get('/metrics', async (_req, res) => {
  res.json({ users: 42 });
});

export default adminRouter;
`,
      'server/server.ts': `
import express from 'express';
import adminRouter from './routes/admin';

const app = express();

// Public, asset, and wildcard routes
app.get('/.well-known/openid-configuration', (_req, res) => res.json({}));
app.get('/api/public/catalog', (_req, res) => res.json([]));
app.get('/health', (_req, res) => res.json({ ok: true }));
app.all('/api/*', (_req, res) => res.status(404).json({ error: 'Not found' }));
app.get('*', (_req, res) => res.sendFile('index.html'));

// Cross-file mounted authenticated router
app.use('/api/admin', requireAuth, isAdmin, adminRouter);

// Prefix-scoped auth middleware for /api/partner/*
app.use('/api/partner', verifyToken);
app.get('/api/partner/orders', async (_req, res) => res.json([]));

// Inline auth middleware & req.user check
app.get('/api/profile', authenticate, async (req, res) => res.json(req.user));
app.get('/api/me', async (req, res) => {
  if (!req.user) return res.status(401).end();
  res.json(req.user);
});

// Genuinely unprotected route that SHOULD be flagged
app.get('/api/internal/export', async (_req, res) => {
  res.json({ secret: true });
});
`,
    });

    const result = mapApp(root);
    const authFindings = result.findings.filter((f) => f.ruleId === 'GP-101');

    expect(authFindings).toHaveLength(1);
    expect(authFindings[0].route?.path).toBe('/api/internal/export');
  });

  it('recognizes authenticateUser, requirePartnerOwner, requireRole, and requireOwner on multi-line Express routes', () => {
    const root = createTempProject({
      'server/routes/partner.ts': `
import express from 'express';

const app = express();
const partnerRouter = express.Router();

app.get(
  '/api/account',
  authenticateUser,
  async (_req, res) => {
    res.json({ ok: true });
  }
);

app.post(
  '/api/partner/listings',
  authenticateUser,
  requirePartnerOwner,
  async (_req, res) => {
    res.json({ created: true });
  }
);

app.delete(
  '/api/admin/audit',
  requireRole('admin'),
  async (_req, res) => {
    res.status(204).end();
  }
);

partnerRouter.patch(
  '/api/items/:id',
  requireOwner,
  async (_req, res) => {
    const cleaned = 'abc'.replace(/['")]/g, '');
    res.json({ cleaned });
  }
);

app.post(
  '/api/unprotected',
  async (_req, res) => {
    res.json({ open: true });
  }
);
`,
    });

    const result = mapApp(root);
    expect(result.routes).toHaveLength(5);

    const authFindings = result.findings.filter((f) => f.ruleId === 'GP-101');
    expect(authFindings).toHaveLength(1);
    expect(authFindings[0].route?.path).toBe('/api/unprotected');
  });
});
