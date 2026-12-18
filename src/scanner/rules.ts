export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type RuleCategory = 'auth' | 'ssrf' | 'injection' | 'secrets';

export interface ScanRule {
  id: string;
  name: string;
  category: RuleCategory;
  severity: Severity;
  description: string;
  remediation: string;
  docsUrl: string;
  patterns: readonly RegExp[];
}

export const DOCS_BASE_URL = 'https://ghostpatch-ten.vercel.app/fixes';

export function buildDocsUrl(ruleId: string): string {
  return `${DOCS_BASE_URL}/${ruleId}`;
}

export const RULES: readonly ScanRule[] = [
  {
    id: 'GP-101',
    name: 'Missing Authentication Check on Route',
    category: 'auth',
    severity: 'HIGH',
    description:
      'An Express or Next.js route handler appears to lack authentication middleware or session/token verification.',
    remediation:
      'Add authentication middleware (e.g., requireAuth / authenticate) or verify the caller session/JWT before processing the request.',
    docsUrl: buildDocsUrl('GP-101'),
    patterns: [
      /\b(?:app|router|server)\.(?:get|post|put|patch|delete|all)\s*\(/i,
      /\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b/,
      /\bexport\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=/,
      /\bexport\s+default\s+(?:async\s+)?function\b/,
    ],
  },
  {
    id: 'GP-102',
    name: 'Unvalidated Outbound Request (SSRF)',
    category: 'ssrf',
    severity: 'HIGH',
    description:
      'A fetch() or axios call uses a dynamic or user-controlled URL without allowlist validation, enabling Server-Side Request Forgery (SSRF).',
    remediation:
      'Validate outbound URLs with new URL(), enforce HTTPS, and check the parsed hostname against an explicit allowlist before calling fetch() or axios.',
    docsUrl: buildDocsUrl('GP-102'),
    patterns: [
      /\bfetch\s*\(\s*(?!['"][^'"]*['"]\s*[,)])[^)]+\)/,
      /\baxios(?:\.(?:get|post|put|patch|delete|head|options|request))?\s*\(\s*(?!['"][^'"]*['"]\s*[,)])[^)]+\)/,
      /\baxios\s*\(\s*\{[\s\S]{0,240}?\burl\s*:\s*(?!['"][^'"]*['"])[^,}\n]+/,
    ],
  },
  {
    id: 'GP-103',
    name: 'Raw SQL Query Injection',
    category: 'injection',
    severity: 'CRITICAL',
    description:
      'A SQL statement is constructed using template interpolation, string concatenation, or an unsafe raw query method, enabling SQL injection.',
    remediation:
      'Use parameterized queries (e.g., $1 / ? placeholders) or safe ORM query builders instead of interpolating variables into SQL strings.',
    docsUrl: buildDocsUrl('GP-103'),
    patterns: [
      /\.\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/,
      /\b(?:sequelize\.query|knex\.raw|sql\.raw)\s*\(\s*(?:`[^`]*\$\{[^`]*`|[^)]*\+)/,
      /\.(?:query|execute|exec|all|get|run)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|WITH)\b[^`]*\$\{[^`]*`/i,
      /\.(?:query|execute|exec|all|get|run)\s*\(\s*(?:"[^"\r\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|WITH)\b[^"\r\n]*"|'[^'\r\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|WITH)\b[^'\r\n]*')\s*\+/i,
      /`[^`]*\b(?:SELECT\s+[\s\S]+?\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b[^`]*\$\{[^`]*`/i,
      /(?:"[^"\r\n]*\b(?:SELECT\s+[^"\r\n]+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b[^"\r\n]*"|'[^'\r\n]*\b(?:SELECT\s+[^'\r\n]+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b[^'\r\n]*')\s*\+/i,
    ],
  },
  {
    id: 'GP-104',
    name: 'Hardcoded Secret or Credential',
    category: 'secrets',
    severity: 'CRITICAL',
    description:
      'A hardcoded API key, token, private key, or password was found in source code.',
    remediation:
      'Remove the secret from source code, rotate the exposed credential immediately, and load it from environment variables or a secret manager.',
    docsUrl: buildDocsUrl('GP-104'),
    patterns: [
      /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/,
      /\bAKIA[0-9A-Z]{16}\b/,
      /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/,
      /\bgithub_pat_[A-Za-z0-9_]{22,}\b/,
      /\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b/,
      /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
      /\bAIza[0-9A-Za-z_-]{35}\b/,
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
      /\b[A-Za-z0-9_]*(?:API_?KEY|API_?SECRET|API_?TOKEN|SECRET_?KEY|APP_?SECRET|SESSION_?SECRET|WEBHOOK_?SECRET|JWT_?SECRET|AUTH_?TOKEN|ACCESS_?TOKEN|PRIVATE_?KEY|CLIENT_?SECRET|DB_?PASSWORD|DATABASE_?PASSWORD|PASSWORD|PASSWD|SIGNING_?SECRET)[A-Za-z0-9_]*\s*[:=]\s*(['"`])([^'"`\r\n]{8,})\1/i,
    ],
  },
] as const;

export const RULES_BY_ID: Readonly<Record<string, ScanRule>> = Object.fromEntries(
  RULES.map((rule) => [rule.id, rule])
);

export function getRuleById(id: string): ScanRule {
  const rule = RULES_BY_ID[id];
  if (!rule) {
    throw new Error(`Unknown GhostPatch rule ID: ${id}`);
  }
  return rule;
}

/**
 * Indicators that a route or file enforces authentication/authorization.
 */
export const AUTH_SIGNAL_PATTERNS: readonly RegExp[] = [
  /\b(?:requireAuth|authenticate|authenticateUser|authenticate[A-Za-z0-9_]+|isAuthenticated|verifyAuth|checkAuth|authMiddleware|withAuth|ensureAuthenticated|ensureAuth|protect|verifyJwt|verifyToken|validateToken|checkToken|jwtAuth|bearerAuth|tokenAuth|sessionAuth|authGuard)\b/i,
  /\b(?:isAdmin|requireAdmin|adminOnly|checkAdmin|adminAuth|requireRole|requireRoles|hasRole|checkRole|authorize|requirePermission|requirePermissions|requireOwner|requirePartnerOwner|requirePartner|isPartner|verifyPartner|requireApiKey|verifyApiKey|apiKeyAuth)\b/i,
  /\b(?:jwt\.verify|jsonwebtoken\.verify|passport\.authenticate)\b/,
  /\b(?:getServerSession|getSession|getToken|currentUser|getAuth|clerkClient|requireSession|verifySession)\b/,
  /\bsupabase\.auth\.getUser\b/,
  /\bauth\s*\(\s*\)/,
  /\breq\.(?:user|auth|session|admin|partner|account|jwt|token)\b/,
  /\bres\.locals\.(?:user|auth|session|admin|partner)\b/,
  /\breq(?:uest)?\.headers(?:\.get\s*\(\s*['"]authorization['"]\s*\)|\.authorization|\[\s*['"]authorization['"]\s*\])/i,
];

/**
 * Route paths that are intentionally public, static assets, or wildcards and should not be flagged by GP-101.
 */
export const PUBLIC_ROUTE_PATTERNS: readonly RegExp[] = [
  /^\/\.well-known(?:\/|$)/i,
  /^\/(?:api\/)?public(?:\/|$)/i,
  /^\/(?:api\/)?(?:health|healthz|ready|readyz|livez|ping|status)(?:\/|$)/i,
  /^\/(?:api\/)?(?:auth\/)?(?:login|signin|sign-in|signup|sign-up|register|logout|signout)(?:\/|$)/i,
  /^\/(?:assets|static)(?:\/|$)/i,
  /^\/(?:favicon\.ico|robots\.txt|manifest\.json|sitemap\.xml|sw\.js|service-worker\.js)$/i,
  /^(?:\*|\/\*|\/\(\.\*\)|\/\{\*[^}]+\}|\/\*[^/]+)$/,
  /^\/api\/\*$/i,
  /\/\*$/,
];

/**
 * Indicators that outbound URLs are validated against an allowlist in the enclosing scope.
 */
export const SSRF_ALLOWLIST_PATTERNS: readonly RegExp[] = [
  /\b(?:ALLOWED_HOSTS|ALLOWED_DOMAINS|ALLOWED_ORIGINS|URL_ALLOWLIST|HOST_ALLOWLIST|SAFE_HOSTS)\b/i,
  /\b(?:isAllowedUrl|validateUrl|isSafeUrl|checkAllowedHost)\b/,
];

/**
 * Placeholder values that should not be flagged as hardcoded secrets (GP-104).
 */
export const SECRET_PLACEHOLDER_PATTERNS: readonly RegExp[] = [
  /^\s*$/,
  /\$\{/,
  /process\.env|import\.meta\.env/i,
  /^(?:changeme|change[-_]?me|placeholder|example|dummy|fake|sample|todo|replace[-_]?me|your[-_].+|xxx+|test[-_]?(?:key|secret|token|password)|<[^>]+>)$/i,
];
