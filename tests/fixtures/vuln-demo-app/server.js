// Intentionally vulnerable Express demo app used as a GhostPatch test fixture.
// Do NOT deploy this file to production.
import express from 'express';

const app = express();
app.use(express.json());

// GP-104: Hardcoded API key
const OPENAI_API_KEY = 'sk-proj-demo1234567890abcdef1234567890';

// Public health check (should not trigger GP-101)
app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

// GP-101 + GP-102: Unauthenticated route passing user input directly to fetch() (SSRF chain)
app.post('/api/proxy', async (req, res) => {
  const upstream = await fetch(req.body.url);
  const body = await upstream.text();
  res.status(upstream.status).send(body);
});

// GP-101 + GP-103: Unauthenticated route executing a raw interpolated SQL query (SQLi chain)
app.get('/api/users/:id', async (req, res) => {
  const rows = await db.query(`SELECT id, email FROM users WHERE id = ${req.params.id}`);
  res.json({ apiKeyLoaded: Boolean(OPENAI_API_KEY), rows });
});

export default app;
