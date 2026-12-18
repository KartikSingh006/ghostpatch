#!/usr/bin/env node

// src/cli.ts
import { existsSync as existsSync4 } from "fs";
import { resolve as resolve4 } from "path";
import { Command } from "commander";
import chalk3 from "chalk";
import ora from "ora";

// src/scanner/mapApp.ts
import { existsSync, readdirSync, readFileSync, statSync } from "fs";
import { basename, dirname, extname, join, relative, resolve } from "path";

// src/scanner/rules.ts
var DOCS_BASE_URL = "https://ghostpatch.vercel.app/fixes";
function buildDocsUrl(ruleId) {
  return `${DOCS_BASE_URL}/${ruleId}`;
}
var RULES = [
  {
    id: "GP-101",
    name: "Missing Authentication Check on Route",
    category: "auth",
    severity: "HIGH",
    description: "An Express or Next.js route handler appears to lack authentication middleware or session/token verification.",
    remediation: "Add authentication middleware (e.g., requireAuth / authenticate) or verify the caller session/JWT before processing the request.",
    docsUrl: buildDocsUrl("GP-101"),
    patterns: [
      /\b(?:app|router|server)\.(?:get|post|put|patch|delete|all)\s*\(/i,
      /\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b/,
      /\bexport\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=/,
      /\bexport\s+default\s+(?:async\s+)?function\b/
    ]
  },
  {
    id: "GP-102",
    name: "Unvalidated Outbound Request (SSRF)",
    category: "ssrf",
    severity: "HIGH",
    description: "A fetch() or axios call uses a dynamic or user-controlled URL without allowlist validation, enabling Server-Side Request Forgery (SSRF).",
    remediation: "Validate outbound URLs with new URL(), enforce HTTPS, and check the parsed hostname against an explicit allowlist before calling fetch() or axios.",
    docsUrl: buildDocsUrl("GP-102"),
    patterns: [
      /\bfetch\s*\(\s*(?!['"][^'"]*['"]\s*[,)])[^)]+\)/,
      /\baxios(?:\.(?:get|post|put|patch|delete|head|options|request))?\s*\(\s*(?!['"][^'"]*['"]\s*[,)])[^)]+\)/,
      /\baxios\s*\(\s*\{[\s\S]{0,240}?\burl\s*:\s*(?!['"][^'"]*['"])[^,}\n]+/
    ]
  },
  {
    id: "GP-103",
    name: "Raw SQL Query Injection",
    category: "injection",
    severity: "CRITICAL",
    description: "A SQL statement is constructed using template interpolation, string concatenation, or an unsafe raw query method, enabling SQL injection.",
    remediation: "Use parameterized queries (e.g., $1 / ? placeholders) or safe ORM query builders instead of interpolating variables into SQL strings.",
    docsUrl: buildDocsUrl("GP-103"),
    patterns: [
      /\.\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/,
      /\b(?:sequelize\.query|knex\.raw|sql\.raw)\s*\(\s*(?:`[^`]*\$\{[^`]*`|[^)]*\+)/,
      /\.(?:query|execute|exec|all|get|run)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|WITH)\b[^`]*\$\{[^`]*`/i,
      /\.(?:query|execute|exec|all|get|run)\s*\(\s*(?:"[^"\r\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|WITH)\b[^"\r\n]*"|'[^'\r\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|WITH)\b[^'\r\n]*')\s*\+/i,
      /`[^`]*\b(?:SELECT\s+[\s\S]+?\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b[^`]*\$\{[^`]*`/i,
      /(?:"[^"\r\n]*\b(?:SELECT\s+[^"\r\n]+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b[^"\r\n]*"|'[^'\r\n]*\b(?:SELECT\s+[^'\r\n]+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b[^'\r\n]*')\s*\+/i
    ]
  },
  {
    id: "GP-104",
    name: "Hardcoded Secret or Credential",
    category: "secrets",
    severity: "CRITICAL",
    description: "A hardcoded API key, token, private key, or password was found in source code.",
    remediation: "Remove the secret from source code, rotate the exposed credential immediately, and load it from environment variables or a secret manager.",
    docsUrl: buildDocsUrl("GP-104"),
    patterns: [
      /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/,
      /\bAKIA[0-9A-Z]{16}\b/,
      /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/,
      /\bgithub_pat_[A-Za-z0-9_]{22,}\b/,
      /\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b/,
      /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
      /\bAIza[0-9A-Za-z_-]{35}\b/,
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
      /\b[A-Za-z0-9_]*(?:API_?KEY|API_?SECRET|API_?TOKEN|SECRET_?KEY|APP_?SECRET|SESSION_?SECRET|WEBHOOK_?SECRET|JWT_?SECRET|AUTH_?TOKEN|ACCESS_?TOKEN|PRIVATE_?KEY|CLIENT_?SECRET|DB_?PASSWORD|DATABASE_?PASSWORD|PASSWORD|PASSWD|SIGNING_?SECRET)[A-Za-z0-9_]*\s*[:=]\s*(['"`])([^'"`\r\n]{8,})\1/i
    ]
  }
];
var RULES_BY_ID = Object.fromEntries(
  RULES.map((rule) => [rule.id, rule])
);
function getRuleById(id) {
  const rule = RULES_BY_ID[id];
  if (!rule) {
    throw new Error(`Unknown GhostPatch rule ID: ${id}`);
  }
  return rule;
}
var AUTH_SIGNAL_PATTERNS = [
  /\b(?:requireAuth|authenticate|authenticateUser|authenticate[A-Za-z0-9_]+|isAuthenticated|verifyAuth|checkAuth|authMiddleware|withAuth|ensureAuthenticated|ensureAuth|protect|verifyJwt|verifyToken|validateToken|checkToken|jwtAuth|bearerAuth|tokenAuth|sessionAuth|authGuard)\b/i,
  /\b(?:isAdmin|requireAdmin|adminOnly|checkAdmin|adminAuth|requireRole|requireRoles|hasRole|checkRole|authorize|requirePermission|requirePermissions|requireOwner|requirePartnerOwner|requirePartner|isPartner|verifyPartner|requireApiKey|verifyApiKey|apiKeyAuth)\b/i,
  /\b(?:jwt\.verify|jsonwebtoken\.verify|passport\.authenticate)\b/,
  /\b(?:getServerSession|getSession|getToken|currentUser|getAuth|clerkClient|requireSession|verifySession)\b/,
  /\bsupabase\.auth\.getUser\b/,
  /\bauth\s*\(\s*\)/,
  /\breq\.(?:user|auth|session|admin|partner|account|jwt|token)\b/,
  /\bres\.locals\.(?:user|auth|session|admin|partner)\b/,
  /\breq(?:uest)?\.headers(?:\.get\s*\(\s*['"]authorization['"]\s*\)|\.authorization|\[\s*['"]authorization['"]\s*\])/i
];
var PUBLIC_ROUTE_PATTERNS = [
  /^\/\.well-known(?:\/|$)/i,
  /^\/(?:api\/)?public(?:\/|$)/i,
  /^\/(?:api\/)?(?:health|healthz|ready|readyz|livez|ping|status)(?:\/|$)/i,
  /^\/(?:api\/)?(?:auth\/)?(?:login|signin|sign-in|signup|sign-up|register|logout|signout)(?:\/|$)/i,
  /^\/(?:assets|static)(?:\/|$)/i,
  /^\/(?:favicon\.ico|robots\.txt|manifest\.json|sitemap\.xml|sw\.js|service-worker\.js)$/i,
  /^(?:\*|\/\*|\/\(\.\*\)|\/\{\*[^}]+\}|\/\*[^/]+)$/,
  /^\/api\/\*$/i,
  /\/\*$/
];
var SSRF_ALLOWLIST_PATTERNS = [
  /\b(?:ALLOWED_HOSTS|ALLOWED_DOMAINS|ALLOWED_ORIGINS|URL_ALLOWLIST|HOST_ALLOWLIST|SAFE_HOSTS)\b/i,
  /\b(?:isAllowedUrl|validateUrl|isSafeUrl|checkAllowedHost)\b/
];
var SECRET_PLACEHOLDER_PATTERNS = [
  /^\s*$/,
  /\$\{/,
  /process\.env|import\.meta\.env/i,
  /^(?:changeme|change[-_]?me|placeholder|example|dummy|fake|sample|todo|replace[-_]?me|your[-_].+|xxx+|test[-_]?(?:key|secret|token|password)|<[^>]+>)$/i
];

// src/scanner/mapApp.ts
var SUPPORTED_EXTENSIONS = /* @__PURE__ */ new Set([".ts", ".js", ".tsx", ".jsx"]);
var DEFAULT_IGNORED_DIRS = /* @__PURE__ */ new Set([
  "node_modules",
  "dist",
  "dev-dist",
  "build",
  ".next",
  "out",
  "coverage",
  ".git",
  ".dart_tool",
  "flutter_build",
  ".flutter-plugins"
]);
var IGNORED_FILE_PATTERNS = [
  /\.d\.ts$/i,
  /\.min\.[jt]sx?$/i,
  /^workbox-.*\.[jt]sx?$/i
];
var SERVER_IMPORT_PATTERN = /(?:\bfrom\s+['"]|\brequire\s*\(\s*['"])(?:express|fastify|koa|hono|@hapi\/hapi|next\/server|node:http|http|node:https|https|node:http2|http2|node:net|net)['"]/;
var SERVER_PATH_PATTERN = /(?:^|\/)(?:server\.[jt]s|(?:server|api|routes|controllers|middleware|backend|handlers)\/|pages\/api\/|app(?:\/.*)?\/route\.[jt]s$)/i;
var FRONTEND_PATH_PATTERN = /(?:^|\/)(?:src\/)?(?:context|contexts|components|hooks|services|views|screens|store|stores|client|browser|ui|pages\/(?!api\/))/i;
var STATIC_ASSET_ROUTE_PATTERN = /\.(?:ico|png|jpe?g|svg|gif|webp|css|js|map|txt|xml|json|woff2?|ttf|eot)$/i;
var SAFE_URL_CALL_PATTERN = /^(?:assertSafe[A-Za-z0-9_]*|isSafeUrl|validateUrl|sanitizeUrl)\s*\(/;
function toPosixPath(filePath) {
  return filePath.replace(/\\/g, "/");
}
function isIgnoredSourceFile(fileName) {
  const base = basename(fileName);
  return IGNORED_FILE_PATTERNS.some((pattern) => pattern.test(base));
}
function trimSnippet(lineText, maxLength = 160) {
  const trimmed = lineText.trim();
  if (trimmed.length <= maxLength) {
    return trimmed;
  }
  return `${trimmed.slice(0, maxLength - 3)}...`;
}
function canStartRegexLiteral(prevNonWs, prevWord) {
  if (prevNonWs === "") {
    return true;
  }
  if ("=([{:;,!&|?+-*%^~<>".includes(prevNonWs)) {
    return true;
  }
  return [
    "return",
    "case",
    "throw",
    "typeof",
    "void",
    "delete",
    "in",
    "of",
    "new",
    "else",
    "do"
  ].includes(prevWord);
}
function stripCommentsPreservingLines(source) {
  const out = [];
  let i = 0;
  const len = source.length;
  let quote = null;
  let prevNonWs = "";
  let prevWord = "";
  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : "";
    if (quote !== null) {
      out.push(ch);
      if (ch === "\\" && i + 1 < len) {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
        prevNonWs = ch;
        prevWord = "";
      }
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      out.push(ch);
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      out.push(" ", " ");
      i += 2;
      while (i < len && source[i] !== "\n" && source[i] !== "\r") {
        out.push(" ");
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      out.push(" ", " ");
      i += 2;
      while (i < len) {
        if (source[i] === "*" && i + 1 < len && source[i + 1] === "/") {
          out.push(" ", " ");
          i += 2;
          break;
        }
        out.push(source[i] === "\n" || source[i] === "\r" ? source[i] : " ");
        i += 1;
      }
      continue;
    }
    if (ch === "/" && canStartRegexLiteral(prevNonWs, prevWord)) {
      out.push(ch);
      i += 1;
      let inCharClass = false;
      while (i < len && source[i] !== "\n" && source[i] !== "\r") {
        const rch = source[i];
        out.push(rch);
        if (rch === "\\" && i + 1 < len) {
          out.push(source[i + 1]);
          i += 2;
          continue;
        }
        if (rch === "[") {
          inCharClass = true;
        } else if (rch === "]") {
          inCharClass = false;
        } else if (rch === "/" && !inCharClass) {
          i += 1;
          break;
        }
        i += 1;
      }
      prevNonWs = "/";
      prevWord = "";
      continue;
    }
    out.push(ch);
    if (!/\s/.test(ch)) {
      if (/[A-Za-z0-9_$]/.test(ch)) {
        prevWord = /[A-Za-z0-9_$]/.test(prevNonWs) ? `${prevWord}${ch}` : ch;
      } else {
        prevWord = "";
      }
      prevNonWs = ch;
    }
    i += 1;
  }
  return out.join("");
}
function getLineAndColumn(content, index) {
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content[i] === "\n") {
      line += 1;
      lastNewline = i;
    }
  }
  return { line, column: index - lastNewline };
}
function findMatchingDelimiterEnd(code, openIndex, openChar, closeChar) {
  let depth = 0;
  let quote = null;
  let prevNonWs = "";
  let prevWord = "";
  for (let i = openIndex; i < code.length; i += 1) {
    const ch = code[i];
    if (quote !== null) {
      if (ch === "\\") {
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
        prevNonWs = ch;
        prevWord = "";
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "/" && canStartRegexLiteral(prevNonWs, prevWord)) {
      i += 1;
      let inCharClass = false;
      while (i < code.length && code[i] !== "\n" && code[i] !== "\r") {
        const rch = code[i];
        if (rch === "\\") {
          i += 2;
          continue;
        }
        if (rch === "[") {
          inCharClass = true;
        } else if (rch === "]") {
          inCharClass = false;
        } else if (rch === "/" && !inCharClass) {
          break;
        }
        i += 1;
      }
      prevNonWs = "/";
      prevWord = "";
      continue;
    }
    if (ch === openChar) {
      depth += 1;
    } else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
    if (!/\s/.test(ch)) {
      if (/[A-Za-z0-9_$]/.test(ch)) {
        prevWord = /[A-Za-z0-9_$]/.test(prevNonWs) ? `${prevWord}${ch}` : ch;
      } else {
        prevWord = "";
      }
      prevNonWs = ch;
    }
  }
  return code.length - 1;
}
function splitTopLevelArgs(argsText) {
  const args = [];
  let start = 0;
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let quote = null;
  for (let i = 0; i < argsText.length; i += 1) {
    const ch = argsText[i];
    if (quote !== null) {
      if (ch === "\\") {
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "(") depthParen += 1;
    else if (ch === ")") depthParen -= 1;
    else if (ch === "{") depthBrace += 1;
    else if (ch === "}") depthBrace -= 1;
    else if (ch === "[") depthBracket += 1;
    else if (ch === "]") depthBracket -= 1;
    else if (ch === "," && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
      args.push(argsText.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = argsText.slice(start).trim();
  if (tail.length > 0) {
    args.push(tail);
  }
  return args;
}
function findAuthSignals(text) {
  const signals = /* @__PURE__ */ new Set();
  for (const pattern of AUTH_SIGNAL_PATTERNS) {
    const match = text.match(pattern);
    if (match) {
      signals.add(match[0]);
    }
  }
  return [...signals];
}
function isPublicRoute(method, routePath) {
  const normalized = routePath.trim();
  if (PUBLIC_ROUTE_PATTERNS.some((pattern) => pattern.test(normalized))) {
    return true;
  }
  if (method.toUpperCase() === "GET" && STATIC_ASSET_ROUTE_PATTERN.test(normalized)) {
    return true;
  }
  return false;
}
function matchesRoutePrefix(routePath, prefix) {
  const cleanPrefix = prefix.replace(/\/+$/, "") || "/";
  if (cleanPrefix === "/") {
    return true;
  }
  return routePath === cleanPrefix || routePath.startsWith(`${cleanPrefix}/`);
}
function inferNextAppRoutePath(relativeFile) {
  const normalized = toPosixPath(relativeFile);
  const match = normalized.match(/(?:^|\/)app(\/.*)?\/route\.[jt]sx?$/i);
  if (!match) {
    return `/${normalized.replace(/\.[jt]sx?$/i, "")}`;
  }
  const rawSegment = match[1] ?? "";
  const cleaned = rawSegment.split("/").filter((segment) => segment.length > 0 && !/^\(.+\)$/.test(segment)).join("/");
  return cleaned ? `/${cleaned}` : "/";
}
function inferNextPagesApiRoutePath(relativeFile) {
  const normalized = toPosixPath(relativeFile);
  const match = normalized.match(/(?:^|\/)pages(\/api\/.+)\.[jt]sx?$/i);
  if (!match) {
    return `/${normalized.replace(/\.[jt]sx?$/i, "")}`;
  }
  const withoutIndex = match[1].replace(/\/index$/i, "");
  return withoutIndex || "/api";
}
function isServerSideFile(relativeFile, strippedSource, routes) {
  if (/^\s*['"]use client['"]/.test(strippedSource)) {
    return false;
  }
  if (routes.length > 0) {
    return true;
  }
  if (SERVER_IMPORT_PATTERN.test(strippedSource)) {
    return true;
  }
  const normalized = toPosixPath(relativeFile);
  const ext = extname(normalized).toLowerCase();
  if (ext === ".tsx" || ext === ".jsx") {
    return false;
  }
  if (FRONTEND_PATH_PATTERN.test(normalized)) {
    return false;
  }
  return SERVER_PATH_PATTERN.test(normalized);
}
function collectSourceFiles(targetPath, options = {}) {
  const resolvedTarget = resolve(targetPath);
  if (!existsSync(resolvedTarget)) {
    throw new Error(`Target path does not exist: ${resolvedTarget}`);
  }
  const ignoredDirs = new Set(DEFAULT_IGNORED_DIRS);
  if (options.ignoreDirs) {
    for (const dir of options.ignoreDirs) {
      ignoredDirs.add(dir);
    }
  }
  const stats = statSync(resolvedTarget);
  if (stats.isFile()) {
    const ext = extname(resolvedTarget).toLowerCase();
    if (SUPPORTED_EXTENSIONS.has(ext) && !isIgnoredSourceFile(resolvedTarget)) {
      return [resolvedTarget];
    }
    return [];
  }
  const collected = [];
  function walk(dir) {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (ignoredDirs.has(entry.name)) {
          continue;
        }
        walk(join(dir, entry.name));
      } else if (entry.isFile()) {
        const ext = extname(entry.name).toLowerCase();
        if (SUPPORTED_EXTENSIONS.has(ext) && !isIgnoredSourceFile(entry.name)) {
          collected.push(join(dir, entry.name));
        }
      }
    }
  }
  walk(resolvedTarget);
  collected.sort((a, b) => a.localeCompare(b));
  return collected;
}
function findNamedFunctionBody(stripped, fnName) {
  const escaped = fnName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const fnRegex = new RegExp(
    `\\b(?:(?:async\\s+)?function\\s+${escaped}\\s*\\(|(?:const|let|var)\\s+${escaped}\\s*=\\s*(?:async\\s*)?\\()`
  );
  const match = fnRegex.exec(stripped);
  if (!match) {
    return null;
  }
  const braceIndex = stripped.indexOf("{", match.index);
  if (braceIndex === -1) {
    return null;
  }
  const endIndex = findMatchingDelimiterEnd(stripped, braceIndex, "{", "}");
  return stripped.slice(match.index, endIndex + 1);
}
function detectExpressRoutes(stripped, originalLines, relativeFile, absoluteFile) {
  const routes = [];
  const useMounts = [];
  const useRegex = /\b(app|server|[A-Za-z_$][\w$]*[Rr]outer|router)\.use\s*\(/g;
  let useMatch;
  while ((useMatch = useRegex.exec(stripped)) !== null) {
    const targetName = useMatch[1];
    const openParen = stripped.indexOf("(", useMatch.index);
    const closeParen = findMatchingDelimiterEnd(stripped, openParen, "(", ")");
    const argsText = stripped.slice(openParen + 1, closeParen);
    const args = splitTopLevelArgs(argsText);
    let prefix = null;
    if (args.length > 0) {
      const prefixMatch = args[0].match(/^(['"`])([^'"`]+)\1$/);
      if (prefixMatch) {
        prefix = prefixMatch[2];
      }
    }
    const signals = findAuthSignals(argsText);
    if (signals.length > 0) {
      const { line } = getLineAndColumn(stripped, useMatch.index);
      useMounts.push({ targetName, prefix, line, signals });
    }
  }
  const routeRegex = /\b(app|server|[A-Za-z_$][\w$]*[Rr]outer|router)\.(get|post|put|patch|delete|all)\s*\(\s*(['"`])([^'"`]+)\3/gi;
  let match;
  while ((match = routeRegex.exec(stripped)) !== null) {
    const targetName = match[1];
    const method = match[2].toUpperCase();
    const routePath = match[4];
    const openParen = stripped.indexOf("(", match.index);
    const closeParen = findMatchingDelimiterEnd(stripped, openParen, "(", ")");
    const routeBlock = stripped.slice(match.index, closeParen + 1);
    const startPos = getLineAndColumn(stripped, match.index);
    const endPos = getLineAndColumn(stripped, closeParen);
    const signals = findAuthSignals(routeBlock);
    const argsText = stripped.slice(openParen + 1, closeParen);
    const args = splitTopLevelArgs(argsText).slice(1);
    for (const arg of args) {
      for (const sig of findAuthSignals(arg)) {
        if (!signals.includes(sig)) {
          signals.push(sig);
        }
      }
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(arg)) {
        const body = findNamedFunctionBody(stripped, arg);
        if (body) {
          for (const sig of findAuthSignals(body)) {
            if (!signals.includes(sig)) {
              signals.push(sig);
            }
          }
        }
      }
    }
    for (const mount of useMounts) {
      if (mount.targetName !== targetName || mount.line >= startPos.line) {
        continue;
      }
      if (mount.prefix === null || matchesRoutePrefix(routePath, mount.prefix)) {
        for (const sig of mount.signals) {
          if (!signals.includes(sig)) {
            signals.push(sig);
          }
        }
      }
    }
    const firstLine = (originalLines[startPos.line - 1] ?? "").trim();
    const snippetSource = firstLine.includes(routePath) || startPos.line >= originalLines.length ? firstLine : `${firstLine} ${(originalLines[startPos.line] ?? "").trim()}`;
    routes.push({
      framework: "express",
      method,
      path: routePath,
      file: relativeFile,
      absoluteFile,
      line: startPos.line,
      endLine: endPos.line,
      hasAuthCheck: signals.length > 0,
      authSignals: signals,
      snippet: trimSnippet(snippetSource)
    });
  }
  return routes;
}
function detectNextJsRoutes(stripped, originalLines, relativeFile, absoluteFile) {
  const routes = [];
  const normalized = toPosixPath(relativeFile);
  const isAppRouterFile = /(?:^|\/)app(?:\/.*)?\/route\.[jt]sx?$/i.test(normalized) || /\bfrom\s+['"]next\/server['"]/.test(stripped);
  const isPagesApiFile = /(?:^|\/)pages\/api\/.+\.[jt]sx?$/i.test(normalized) || /\bNextApiRequest\b|\bNextApiResponse\b/.test(stripped);
  if (isAppRouterFile) {
    const appHandlerRegex = /\bexport\s+(?:async\s+)?(?:function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*=)/g;
    let match;
    while ((match = appHandlerRegex.exec(stripped)) !== null) {
      const method = (match[1] ?? match[2]).toUpperCase();
      const startPos = getLineAndColumn(stripped, match.index);
      const braceIndex = stripped.indexOf("{", match.index);
      const endIndex = braceIndex !== -1 ? findMatchingDelimiterEnd(stripped, braceIndex, "{", "}") : Math.min(stripped.length - 1, match.index + 200);
      const endPos = getLineAndColumn(stripped, endIndex);
      const block = stripped.slice(match.index, endIndex + 1);
      const signals = findAuthSignals(block);
      routes.push({
        framework: "nextjs-app",
        method,
        path: inferNextAppRoutePath(relativeFile),
        file: relativeFile,
        absoluteFile,
        line: startPos.line,
        endLine: endPos.line,
        hasAuthCheck: signals.length > 0,
        authSignals: signals,
        snippet: trimSnippet(originalLines[startPos.line - 1] ?? "")
      });
    }
  }
  if (isPagesApiFile) {
    const pagesHandlerRegex = /\bexport\s+default\s+(?:(?:async\s+)?function\s*\w*\s*\(|(?:async\s+)?\([^)]*\)\s*=>|(\w+)\s*\()/g;
    const match = pagesHandlerRegex.exec(stripped);
    if (match) {
      const startPos = getLineAndColumn(stripped, match.index);
      const signals = findAuthSignals(stripped);
      routes.push({
        framework: "nextjs-pages",
        method: "ALL",
        path: inferNextPagesApiRoutePath(relativeFile),
        file: relativeFile,
        absoluteFile,
        line: startPos.line,
        endLine: originalLines.length,
        hasAuthCheck: signals.length > 0,
        authSignals: signals,
        snippet: trimSnippet(originalLines[startPos.line - 1] ?? "")
      });
    }
  }
  return routes;
}
function findEnclosingRoute(routes, line) {
  return routes.find((route) => line >= route.line && line <= route.endLine);
}
function createFinding(ruleId, file, absoluteFile, line, column, snippet, message, route) {
  const rule = getRuleById(ruleId);
  return {
    ruleId: rule.id,
    ruleName: rule.name,
    category: rule.category,
    severity: rule.severity,
    docsUrl: rule.docsUrl,
    file,
    absoluteFile,
    line,
    column,
    snippet,
    message,
    remediation: rule.remediation,
    ...route ? {
      route: {
        method: route.method,
        path: route.path,
        framework: route.framework
      }
    } : {}
  };
}
function detectMissingAuthFindings(routes) {
  const findings = [];
  for (const route of routes) {
    if (route.hasAuthCheck || isPublicRoute(route.method, route.path)) {
      continue;
    }
    findings.push(
      createFinding(
        "GP-101",
        route.file,
        route.absoluteFile,
        route.line,
        1,
        route.snippet,
        `Unauthenticated ${route.framework} route "${route.method} ${route.path}" has no detected authentication check.`,
        route
      )
    );
  }
  return findings;
}
function isStaticStringExpression(expr) {
  const trimmed = expr.trim();
  if (/^['"][^'"]*['"]$/.test(trimmed) || /^`[^`$]*`$/.test(trimmed)) {
    return true;
  }
  if (trimmed.includes("+")) {
    const parts = trimmed.split("+").map((p) => p.trim());
    return parts.length > 1 && parts.every((p) => /^['"][^'"]*['"]$/.test(p) || /^`[^`$]*`$/.test(p));
  }
  return false;
}
function isAlreadyValidatedUrlTarget(expr) {
  const trimmed = expr.trim();
  return isStaticStringExpression(trimmed) || SAFE_URL_CALL_PATTERN.test(trimmed);
}
function hasNearbySsrfAllowlist(originalLines, line, targetExpr, enclosingRoute) {
  let contextWindow;
  if (enclosingRoute) {
    contextWindow = originalLines.slice(Math.max(0, enclosingRoute.line - 1), enclosingRoute.endLine).join("\n");
  } else {
    contextWindow = originalLines.slice(Math.max(0, line - 20), line + 5).join("\n");
  }
  if (SSRF_ALLOWLIST_PATTERNS.some((pattern) => pattern.test(contextWindow))) {
    return true;
  }
  const trimmedTarget = targetExpr.trim();
  if (/^[A-Za-z_$][\w$]*$/.test(trimmedTarget)) {
    const escaped = trimmedTarget.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const targetValidatedPattern = new RegExp(
      `(?:\\b${escaped}\\s*=\\s*assertSafe[A-Za-z0-9_]*\\s*\\(|\\bassertSafe[A-Za-z0-9_]*\\s*\\(\\s*${escaped}\\b)`
    );
    if (targetValidatedPattern.test(contextWindow)) {
      return true;
    }
  }
  return false;
}
function detectSsrfFindings(stripped, originalLines, relativeFile, absoluteFile, routes) {
  if (!isServerSideFile(relativeFile, stripped, routes)) {
    return [];
  }
  const findings = [];
  const seenLines = /* @__PURE__ */ new Set();
  const fetchRegex = /\bfetch\s*\(/g;
  let match;
  while ((match = fetchRegex.exec(stripped)) !== null) {
    const openParen = stripped.indexOf("(", match.index);
    const closeParen = findMatchingDelimiterEnd(stripped, openParen, "(", ")");
    const argsText = stripped.slice(openParen + 1, closeParen).trim();
    const firstArg = extractFirstArgument(argsText);
    if (!firstArg || isAlreadyValidatedUrlTarget(firstArg)) {
      continue;
    }
    const { line, column } = getLineAndColumn(stripped, match.index);
    if (seenLines.has(line)) {
      continue;
    }
    const enclosingRoute = findEnclosingRoute(routes, line);
    if (hasNearbySsrfAllowlist(originalLines, line, firstArg, enclosingRoute)) {
      continue;
    }
    seenLines.add(line);
    findings.push(
      createFinding(
        "GP-102",
        relativeFile,
        absoluteFile,
        line,
        column,
        trimSnippet(originalLines[line - 1] ?? ""),
        `Unvalidated fetch() call uses dynamic target "${trimSnippet(firstArg, 60)}" without allowlist validation.`,
        enclosingRoute
      )
    );
  }
  const axiosRegex = /\baxios(?:\.(get|post|put|patch|delete|head|options|request))?\s*\(/g;
  while ((match = axiosRegex.exec(stripped)) !== null) {
    const methodName = match[1];
    const openParen = stripped.indexOf("(", match.index);
    const closeParen = findMatchingDelimiterEnd(stripped, openParen, "(", ")");
    const argsText = stripped.slice(openParen + 1, closeParen).trim();
    let dynamicTarget = null;
    if (argsText.startsWith("{")) {
      const urlPropMatch = argsText.match(/\burl\s*:\s*([^,}\n]+)/);
      if (urlPropMatch) {
        const urlExpr = urlPropMatch[1].trim();
        if (!isAlreadyValidatedUrlTarget(urlExpr)) {
          dynamicTarget = urlExpr;
        }
      }
    } else {
      const firstArg = extractFirstArgument(argsText);
      if (firstArg && !isAlreadyValidatedUrlTarget(firstArg)) {
        dynamicTarget = firstArg;
      }
    }
    if (!dynamicTarget) {
      continue;
    }
    const { line, column } = getLineAndColumn(stripped, match.index);
    if (seenLines.has(line)) {
      continue;
    }
    const enclosingRoute = findEnclosingRoute(routes, line);
    if (hasNearbySsrfAllowlist(originalLines, line, dynamicTarget, enclosingRoute)) {
      continue;
    }
    seenLines.add(line);
    const callLabel = methodName ? `axios.${methodName}()` : "axios()";
    findings.push(
      createFinding(
        "GP-102",
        relativeFile,
        absoluteFile,
        line,
        column,
        trimSnippet(originalLines[line - 1] ?? ""),
        `Unvalidated ${callLabel} call uses dynamic target "${trimSnippet(dynamicTarget, 60)}" without allowlist validation.`,
        enclosingRoute
      )
    );
  }
  return findings;
}
function extractFirstArgument(argsText) {
  const args = splitTopLevelArgs(argsText);
  return args[0] ?? "";
}
function detectRawSqlFindings(stripped, originalLines, relativeFile, absoluteFile, routes) {
  const rule = getRuleById("GP-103");
  const findings = [];
  const seenLines = /* @__PURE__ */ new Set();
  for (const basePattern of rule.patterns) {
    const flags = basePattern.flags.includes("g") ? basePattern.flags : `${basePattern.flags}g`;
    const regex = new RegExp(basePattern.source, flags);
    let match;
    while ((match = regex.exec(stripped)) !== null) {
      const { line, column } = getLineAndColumn(stripped, match.index);
      if (seenLines.has(line)) {
        continue;
      }
      seenLines.add(line);
      const enclosingRoute = findEnclosingRoute(routes, line);
      findings.push(
        createFinding(
          "GP-103",
          relativeFile,
          absoluteFile,
          line,
          column,
          trimSnippet(originalLines[line - 1] ?? ""),
          "Raw SQL query uses string interpolation, concatenation, or an unsafe raw query helper.",
          enclosingRoute
        )
      );
    }
  }
  return findings;
}
function isPlaceholderSecret(value) {
  return SECRET_PLACEHOLDER_PATTERNS.some((pattern) => pattern.test(value));
}
function detectHardcodedSecretFindings(stripped, originalLines, relativeFile, absoluteFile, routes) {
  const rule = getRuleById("GP-104");
  const findings = [];
  const seenLines = /* @__PURE__ */ new Set();
  for (let i = 0; i < rule.patterns.length; i += 1) {
    const basePattern = rule.patterns[i];
    const isGenericAssignmentPattern = i === rule.patterns.length - 1;
    const flags = basePattern.flags.includes("g") ? basePattern.flags : `${basePattern.flags}g`;
    const regex = new RegExp(basePattern.source, flags);
    let match;
    while ((match = regex.exec(stripped)) !== null) {
      if (isGenericAssignmentPattern) {
        const candidateValue = match[2] ?? "";
        if (isPlaceholderSecret(candidateValue)) {
          continue;
        }
      }
      const { line, column } = getLineAndColumn(stripped, match.index);
      if (seenLines.has(line)) {
        continue;
      }
      seenLines.add(line);
      const enclosingRoute = findEnclosingRoute(routes, line);
      findings.push(
        createFinding(
          "GP-104",
          relativeFile,
          absoluteFile,
          line,
          column,
          trimSnippet(originalLines[line - 1] ?? ""),
          "Hardcoded secret or credential detected in source code.",
          enclosingRoute
        )
      );
    }
  }
  return findings;
}
function resolveRelativeImportPath(fromAbsoluteFile, importSpecifier) {
  if (!importSpecifier.startsWith(".")) {
    return null;
  }
  const baseDir = dirname(fromAbsoluteFile);
  const strippedExt = importSpecifier.replace(/\.[cm]?[jt]sx?$/i, "");
  const candidates = [
    resolve(baseDir, importSpecifier),
    resolve(baseDir, `${strippedExt}.ts`),
    resolve(baseDir, `${strippedExt}.js`),
    resolve(baseDir, `${strippedExt}.tsx`),
    resolve(baseDir, `${strippedExt}.jsx`),
    resolve(baseDir, strippedExt, "index.ts"),
    resolve(baseDir, strippedExt, "index.js")
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}
function collectMountedRouterAuth(absoluteFiles) {
  var _a;
  const protectedRouters = /* @__PURE__ */ new Map();
  for (const file of absoluteFiles) {
    const source = readFileSync(file, "utf8");
    const stripped = stripCommentsPreservingLines(source);
    if (!/\.(?:use)\s*\(/.test(stripped)) {
      continue;
    }
    const imports = /* @__PURE__ */ new Map();
    const esmImportRegex = /\bimport\s+(?:([A-Za-z_$][\w$]*)|\{([^}]+)\})\s+from\s+['"]([^'"]+)['"]/g;
    let impMatch;
    while ((impMatch = esmImportRegex.exec(stripped)) !== null) {
      const specifier = impMatch[3];
      const resolved = resolveRelativeImportPath(file, specifier);
      if (!resolved) {
        continue;
      }
      if (impMatch[1]) {
        imports.set(impMatch[1], resolved);
      }
      if (impMatch[2]) {
        for (const part of impMatch[2].split(",")) {
          const alias = (_a = part.trim().split(/\s+as\s+/).pop()) == null ? void 0 : _a.trim();
          if (alias) {
            imports.set(alias, resolved);
          }
        }
      }
    }
    const cjsRequireRegex = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
    let reqMatch;
    while ((reqMatch = cjsRequireRegex.exec(stripped)) !== null) {
      const resolved = resolveRelativeImportPath(file, reqMatch[2]);
      if (resolved) {
        imports.set(reqMatch[1], resolved);
      }
    }
    if (imports.size === 0) {
      continue;
    }
    const useRegex = /\b(?:app|server|[A-Za-z_$][\w$]*[Rr]outer|router)\.use\s*\(/g;
    let useMatch;
    while ((useMatch = useRegex.exec(stripped)) !== null) {
      const openParen = stripped.indexOf("(", useMatch.index);
      const closeParen = findMatchingDelimiterEnd(stripped, openParen, "(", ")");
      const argsText = stripped.slice(openParen + 1, closeParen);
      const signals = findAuthSignals(argsText);
      if (signals.length === 0) {
        continue;
      }
      const args = splitTopLevelArgs(argsText);
      for (const arg of args) {
        const targetFile = imports.get(arg);
        if (targetFile) {
          const existing = protectedRouters.get(targetFile) ?? [];
          for (const sig of signals) {
            if (!existing.includes(sig)) {
              existing.push(sig);
            }
          }
          protectedRouters.set(targetFile, existing);
        }
      }
    }
  }
  return protectedRouters;
}
function scanFile(absoluteFile, rootDir, inheritedAuthSignals = []) {
  const source = readFileSync(absoluteFile, "utf8");
  const relativeFile = toPosixPath(relative(rootDir, absoluteFile) || absoluteFile);
  const originalLines = source.split(/\r?\n/);
  const stripped = stripCommentsPreservingLines(source);
  const routes = [
    ...detectExpressRoutes(stripped, originalLines, relativeFile, absoluteFile),
    ...detectNextJsRoutes(stripped, originalLines, relativeFile, absoluteFile)
  ].sort((a, b) => a.line - b.line);
  if (inheritedAuthSignals.length > 0) {
    for (const route of routes) {
      for (const sig of inheritedAuthSignals) {
        if (!route.authSignals.includes(sig)) {
          route.authSignals.push(sig);
        }
      }
      route.hasAuthCheck = route.authSignals.length > 0;
    }
  }
  const findings = [
    ...detectMissingAuthFindings(routes),
    ...detectSsrfFindings(stripped, originalLines, relativeFile, absoluteFile, routes),
    ...detectRawSqlFindings(stripped, originalLines, relativeFile, absoluteFile, routes),
    ...detectHardcodedSecretFindings(stripped, originalLines, relativeFile, absoluteFile, routes)
  ].sort((a, b) => a.line - b.line || a.column - b.column);
  return {
    file: relativeFile,
    absoluteFile,
    routes,
    findings
  };
}
function mapApp(targetPath, options = {}) {
  const resolvedTarget = resolve(targetPath);
  const stats = statSync(resolvedTarget);
  const rootDir = stats.isDirectory() ? resolvedTarget : resolve(resolvedTarget, "..");
  const absoluteFiles = collectSourceFiles(resolvedTarget, options);
  const mountedRouterAuth = collectMountedRouterAuth(absoluteFiles);
  const files = absoluteFiles.map(
    (file) => scanFile(file, rootDir, mountedRouterAuth.get(file) ?? [])
  );
  const routes = files.flatMap((result) => result.routes);
  const findings = files.flatMap((result) => result.findings);
  const bySeverity = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0
  };
  for (const finding of findings) {
    bySeverity[finding.severity] += 1;
  }
  return {
    rootDir,
    scannedFiles: files.map((result) => result.file),
    routes,
    findings,
    files,
    summary: {
      totalFiles: files.length,
      totalRoutes: routes.length,
      unauthenticatedRoutes: routes.filter((route) => !route.hasAuthCheck).length,
      totalFindings: findings.length,
      bySeverity
    }
  };
}

// src/scanner/externalScanners.ts
import { execFile } from "child_process";
import { accessSync, constants, existsSync as existsSync2, statSync as statSync2 } from "fs";
import { homedir } from "os";
import { delimiter, join as join2, resolve as resolve2 } from "path";
import { promisify } from "util";
var execFileAsync = promisify(execFile);
var EXTERNAL_ENGINES = [
  "gitleaks",
  "trivy",
  "semgrep"
];
var ENGINE_INSTALL_HINTS = {
  gitleaks: process.platform === "win32" ? "winget install Gitleaks.Gitleaks  (or: brew install gitleaks)" : "brew install gitleaks  (or: go install github.com/gitleaks/gitleaks/v8@latest)",
  trivy: process.platform === "win32" ? "winget install AquaSecurity.Trivy  (or: brew install trivy)" : "brew install trivy  (or: curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh)",
  semgrep: "pipx install semgrep  (or: brew install semgrep)"
};
function getGhostpatchBinDir() {
  return join2(homedir(), ".ghostpatch", "bin");
}
function isExecutableFile(filePath) {
  try {
    if (!existsSync2(filePath) || !statSync2(filePath).isFile()) {
      return false;
    }
    if (process.platform === "win32") {
      return true;
    }
    accessSync(filePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}
function getCandidateNames(engine) {
  if (process.platform === "win32") {
    const pathExt = (process.env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM").split(";").map((ext) => ext.trim().toLowerCase()).filter(Boolean);
    return [engine, ...pathExt.map((ext) => `${engine}${ext}`)];
  }
  return [engine];
}
function resolveEngineBinary(engine, options = {}) {
  const candidates = getCandidateNames(engine);
  const cacheDir = options.cacheDir ?? getGhostpatchBinDir();
  for (const name of candidates) {
    const cachedCandidate = join2(cacheDir, name);
    if (isExecutableFile(cachedCandidate)) {
      return { binaryPath: cachedCandidate, source: "cache" };
    }
  }
  const rawPath = options.envPath ?? process.env.PATH ?? "";
  const pathDirs = rawPath.split(delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    for (const name of candidates) {
      const candidate = join2(dir, name);
      if (isExecutableFile(candidate)) {
        return { binaryPath: candidate, source: "path" };
      }
    }
  }
  return { binaryPath: null, source: null };
}
function detectExternalEngines(options = {}) {
  return EXTERNAL_ENGINES.map((engine) => {
    const { binaryPath, source } = resolveEngineBinary(engine, options);
    return {
      engine,
      installed: binaryPath !== null,
      binaryPath,
      source,
      installHint: ENGINE_INSTALL_HINTS[engine]
    };
  });
}
function buildEngineArgs(engine, targetPath) {
  const resolved = resolve2(targetPath);
  switch (engine) {
    case "gitleaks":
      return ["detect", "--source", resolved, "--report-format", "json", "--report-path", "-", "--no-git"];
    case "trivy":
      return ["fs", "--format", "json", "--quiet", resolved];
    case "semgrep":
      return ["--config=auto", "--json", "--quiet", resolved];
  }
}
async function defaultExecCommand(binary, args, options) {
  try {
    const { stdout, stderr } = await execFileAsync(binary, args, {
      timeout: options.timeout,
      maxBuffer: options.maxBuffer,
      windowsHide: true
    });
    return { stdout: String(stdout ?? ""), stderr: String(stderr ?? ""), exitCode: 0 };
  } catch (error) {
    const err = error;
    const exitCode = typeof err.code === "number" ? err.code : 1;
    return {
      stdout: err.stdout ? String(err.stdout) : "",
      stderr: err.stderr ? String(err.stderr) : err.message ?? "",
      exitCode
    };
  }
}
function parseJsonSafely(stdout) {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return { parsed: null, ok: true };
  }
  try {
    return { parsed: JSON.parse(trimmed), ok: true };
  } catch {
    const firstBracket = trimmed.indexOf("[");
    const firstBrace = trimmed.indexOf("{");
    let start = -1;
    if (firstBracket !== -1 && firstBrace !== -1) {
      start = Math.min(firstBracket, firstBrace);
    } else {
      start = Math.max(firstBracket, firstBrace);
    }
    if (start > 0) {
      try {
        return { parsed: JSON.parse(trimmed.slice(start)), ok: true };
      } catch {
        return { parsed: null, ok: false };
      }
    }
    return { parsed: null, ok: false };
  }
}
async function runSingleEngine(status, targetPath, execCommand, timeout, maxBuffer) {
  if (!status.installed || !status.binaryPath) {
    return {
      engine: status.engine,
      ran: false,
      exitCode: null,
      rawOutput: null
    };
  }
  const args = buildEngineArgs(status.engine, targetPath);
  try {
    const { stdout, stderr, exitCode } = await execCommand(status.binaryPath, args, {
      timeout,
      maxBuffer
    });
    const { parsed, ok } = parseJsonSafely(stdout);
    if (!ok) {
      return {
        engine: status.engine,
        ran: true,
        exitCode,
        rawOutput: null,
        error: stderr.trim() || `Failed to parse ${status.engine} JSON output (exit ${exitCode})`
      };
    }
    const acceptableExit = exitCode === 0 || exitCode === 1 && (status.engine === "gitleaks" || status.engine === "semgrep");
    if (!acceptableExit && parsed === null) {
      return {
        engine: status.engine,
        ran: true,
        exitCode,
        rawOutput: null,
        error: stderr.trim() || `${status.engine} exited with code ${exitCode}`
      };
    }
    return {
      engine: status.engine,
      ran: true,
      exitCode,
      rawOutput: parsed
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      engine: status.engine,
      ran: false,
      exitCode: null,
      rawOutput: null,
      error: message
    };
  }
}
async function runExternalScanners(targetPath, options = {}) {
  const enginesChecked = options.engineStatuses ?? detectExternalEngines({
    cacheDir: options.cacheDir,
    envPath: options.envPath
  });
  const installed = enginesChecked.filter((e) => e.installed && e.binaryPath);
  if (installed.length === 0) {
    return {
      enginesChecked,
      enginesRan: [],
      results: []
    };
  }
  const execCommand = options.execCommand ?? defaultExecCommand;
  const timeout = options.timeoutMs ?? 12e4;
  const maxBuffer = options.maxBufferBytes ?? 50 * 1024 * 1024;
  const results = await Promise.all(
    installed.map((status) => runSingleEngine(status, targetPath, execCommand, timeout, maxBuffer))
  );
  const enginesRan = results.filter((r) => r.ran && !r.error).map((r) => r.engine);
  return {
    enginesChecked,
    enginesRan,
    results
  };
}

// src/scanner/normalize.ts
import { isAbsolute, relative as relative2, resolve as resolve3 } from "path";
var SEVERITY_RANK = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1
};
var SOURCE_PRIORITY = {
  native: 4,
  semgrep: 3,
  gitleaks: 2,
  trivy: 1
};
function toPosixPath2(value) {
  return value.replace(/\\/g, "/").replace(/^\.\//, "");
}
function normalizeFilePath(rawPath, rootDir) {
  const cleaned = rawPath.trim();
  const abs = isAbsolute(cleaned) ? resolve3(cleaned) : resolve3(rootDir, cleaned);
  const rel = relative2(rootDir, abs);
  const file = rel && !rel.startsWith("..") ? toPosixPath2(rel) : toPosixPath2(cleaned);
  return { file, absoluteFile: abs };
}
function normalizeSeverity(raw, fallback = "MEDIUM") {
  const value = String(raw ?? "").trim().toUpperCase();
  if (value === "CRITICAL") return "CRITICAL";
  if (value === "HIGH" || value === "ERROR") return "HIGH";
  if (value === "MEDIUM" || value === "MODERATE" || value === "WARNING" || value === "WARN") {
    return "MEDIUM";
  }
  if (value === "LOW" || value === "INFO" || value === "NOTE") return "LOW";
  return fallback;
}
function trimSnippet2(value, maxLength = 160) {
  const text = String(value ?? "").replace(/\s+/g, " ").trim();
  if (text.length <= maxLength) {
    return text;
  }
  return `${text.slice(0, maxLength - 3)}...`;
}
function findEnclosingRouteForFile(routes, file, line) {
  if (!routes || routes.length === 0 || line <= 0) {
    return void 0;
  }
  const match = routes.find((r) => r.file === file && line >= r.line && line <= r.endLine);
  if (!match) {
    return void 0;
  }
  return {
    method: match.method,
    path: match.path,
    framework: match.framework
  };
}
function makeFindingId(source, ruleId, file, line) {
  return `${source}:${ruleId}:${file}:${line}`;
}
function normalizeNativeFindings(appMap) {
  return appMap.findings.map((finding) => ({
    id: makeFindingId("native", finding.ruleId, finding.file, finding.line),
    source: "native",
    ruleId: finding.ruleId,
    ruleName: finding.ruleName,
    category: finding.category,
    severity: finding.severity,
    file: finding.file,
    absoluteFile: finding.absoluteFile,
    line: finding.line,
    column: finding.column,
    message: finding.message,
    snippet: finding.snippet,
    remediation: finding.remediation,
    docsUrl: finding.docsUrl,
    ...finding.route ? { route: finding.route } : {}
  }));
}
function normalizeGitleaksOutput(raw, rootDir, routes) {
  var _a, _b;
  if (!Array.isArray(raw)) {
    return [];
  }
  const findings = [];
  for (const item of raw) {
    if (!item || typeof item !== "object" || !item.File) {
      continue;
    }
    const ruleId = ((_a = item.RuleID) == null ? void 0 : _a.trim()) || "gitleaks-secret";
    const { file, absoluteFile } = normalizeFilePath(item.File, rootDir);
    const line = typeof item.StartLine === "number" && item.StartLine > 0 ? item.StartLine : 1;
    const column = typeof item.StartColumn === "number" && item.StartColumn > 0 ? item.StartColumn : 1;
    const description = ((_b = item.Description) == null ? void 0 : _b.trim()) || `Hardcoded secret matched rule "${ruleId}"`;
    let snippetSource = item.Match ?? item.Secret ?? "";
    if (item.Secret && item.Secret.length > 8) {
      const masked = `${item.Secret.slice(0, 4)}***${item.Secret.slice(-4)}`;
      snippetSource = snippetSource.split(item.Secret).join(masked);
    }
    const route = findEnclosingRouteForFile(routes, file, line);
    findings.push({
      id: makeFindingId("gitleaks", ruleId, file, line),
      source: "gitleaks",
      ruleId,
      ruleName: `Hardcoded Secret (${ruleId})`,
      category: "secrets",
      severity: "CRITICAL",
      file,
      absoluteFile,
      line,
      column,
      message: `${description} detected by Gitleaks.`,
      snippet: trimSnippet2(snippetSource),
      remediation: "Revoke and rotate the exposed credential immediately, remove it from source control, and load it from environment variables or a secret manager.",
      docsUrl: buildDocsUrl("GP-104"),
      ...route ? { route } : {}
    });
  }
  return findings;
}
function normalizeTrivyOutput(raw, rootDir, routes) {
  var _a, _b, _c, _d, _e, _f, _g, _h, _i, _j, _k, _l, _m, _n, _o, _p, _q, _r, _s, _t;
  if (!raw || typeof raw !== "object") {
    return [];
  }
  const report = raw;
  if (!Array.isArray(report.Results)) {
    return [];
  }
  const findings = [];
  for (const result of report.Results) {
    const target = (_a = result.Target) == null ? void 0 : _a.trim();
    if (!target) {
      continue;
    }
    const { file, absoluteFile } = normalizeFilePath(target, rootDir);
    if (Array.isArray(result.Vulnerabilities)) {
      for (const vuln of result.Vulnerabilities) {
        const ruleId = (_b = vuln.VulnerabilityID) == null ? void 0 : _b.trim();
        if (!ruleId) {
          continue;
        }
        const pkg = ((_c = vuln.PkgName) == null ? void 0 : _c.trim()) || "dependency";
        const installed = ((_d = vuln.InstalledVersion) == null ? void 0 : _d.trim()) || "unknown";
        const fixed = (_e = vuln.FixedVersion) == null ? void 0 : _e.trim();
        const severity = normalizeSeverity(vuln.Severity, "HIGH");
        const docsUrl = ((_f = vuln.PrimaryURL) == null ? void 0 : _f.trim()) || ((_h = (_g = vuln.References) == null ? void 0 : _g[0]) == null ? void 0 : _h.trim()) || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(ruleId)}`;
        const title = ((_i = vuln.Title) == null ? void 0 : _i.trim()) || `${pkg}@${installed} vulnerable to ${ruleId}`;
        const remediation = fixed ? `Upgrade ${pkg} from ${installed} to ${fixed} (or later) and rebuild lockfiles.` : `Check upstream advisory for ${ruleId} and mitigate or replace ${pkg}@${installed}.`;
        findings.push({
          id: makeFindingId("trivy", ruleId, file, 1),
          source: "trivy",
          ruleId,
          ruleName: `${ruleId} in ${pkg}`,
          category: "cve",
          severity,
          file,
          absoluteFile,
          line: 1,
          column: 1,
          message: `${title} (${pkg}@${installed}${fixed ? ` -> fix: ${fixed}` : ""}).`,
          snippet: trimSnippet2(`${pkg}@${installed}${fixed ? ` (fixed in ${fixed})` : ""}`),
          remediation,
          docsUrl,
          packageName: pkg,
          installedVersion: installed,
          ...fixed ? { fixedVersion: fixed } : {}
        });
      }
    }
    if (Array.isArray(result.Secrets)) {
      for (const secret of result.Secrets) {
        const ruleId = ((_j = secret.RuleID) == null ? void 0 : _j.trim()) || "trivy-secret";
        const line = typeof secret.StartLine === "number" && secret.StartLine > 0 ? secret.StartLine : 1;
        const route = findEnclosingRouteForFile(routes, file, line);
        findings.push({
          id: makeFindingId("trivy", ruleId, file, line),
          source: "trivy",
          ruleId,
          ruleName: ((_k = secret.Title) == null ? void 0 : _k.trim()) || `Hardcoded Secret (${ruleId})`,
          category: "secrets",
          severity: normalizeSeverity(secret.Severity, "CRITICAL"),
          file,
          absoluteFile,
          line,
          column: 1,
          message: `${((_l = secret.Title) == null ? void 0 : _l.trim()) || "Exposed secret"} detected by Trivy.`,
          snippet: trimSnippet2(secret.Match ?? ""),
          remediation: "Rotate the exposed secret immediately and move it to environment variables or a secret manager.",
          docsUrl: buildDocsUrl("GP-104"),
          ...route ? { route } : {}
        });
      }
    }
    if (Array.isArray(result.Misconfigurations)) {
      for (const misconfig of result.Misconfigurations) {
        const ruleId = ((_m = misconfig.ID) == null ? void 0 : _m.trim()) || "trivy-misconfig";
        const line = typeof ((_n = misconfig.CauseMetadata) == null ? void 0 : _n.StartLine) === "number" && misconfig.CauseMetadata.StartLine > 0 ? misconfig.CauseMetadata.StartLine : 1;
        findings.push({
          id: makeFindingId("trivy", ruleId, file, line),
          source: "trivy",
          ruleId,
          ruleName: ((_o = misconfig.Title) == null ? void 0 : _o.trim()) || ruleId,
          category: "misconfig",
          severity: normalizeSeverity(misconfig.Severity, "MEDIUM"),
          file,
          absoluteFile,
          line,
          column: 1,
          message: ((_p = misconfig.Message) == null ? void 0 : _p.trim()) || ((_q = misconfig.Description) == null ? void 0 : _q.trim()) || ((_r = misconfig.Title) == null ? void 0 : _r.trim()) || ruleId,
          snippet: trimSnippet2(misconfig.Title ?? ruleId),
          remediation: ((_s = misconfig.Resolution) == null ? void 0 : _s.trim()) || `Review and remediate infrastructure misconfiguration ${ruleId}.`,
          docsUrl: ((_t = misconfig.PrimaryURL) == null ? void 0 : _t.trim()) || buildDocsUrl(ruleId)
        });
      }
    }
  }
  return findings;
}
function classifySemgrepCategory(checkId, message, cweText) {
  const haystack = `${checkId} ${message} ${cweText}`.toLowerCase();
  if (/\b(?:ssrf|server[- ]side[- ]request|cwe-918|unvalidated[- ]url)\b/.test(haystack)) {
    return "ssrf";
  }
  if (/\b(?:sql[- ]?i|sqli|sql[- ]injection|cwe-89|command[- ]injection|os[- ]injection|cwe-78|code[- ]injection|cwe-94|xss|cwe-79|injection)\b/.test(
    haystack
  )) {
    return "injection";
  }
  if (/\b(?:hardcoded[- ]?(?:secret|password|key|token|credential)|secret|api[-_]?key|cwe-798|cwe-259)\b/.test(
    haystack
  )) {
    return "secrets";
  }
  if (/\b(?:missing[- ]auth|unauthenticated|broken[- ]access|jwt|csrf|cors|authorization|authentication|cwe-306|cwe-287|cwe-862)\b/.test(
    haystack
  )) {
    return "auth";
  }
  return "other";
}
function inferSemgrepDocsUrl(ruleId, category, metadata) {
  var _a, _b, _c, _d;
  const metaUrl = ((_a = metadata == null ? void 0 : metadata.shortlink) == null ? void 0 : _a.trim()) || ((_b = metadata == null ? void 0 : metadata.source) == null ? void 0 : _b.trim()) || ((_d = (_c = metadata == null ? void 0 : metadata.references) == null ? void 0 : _c[0]) == null ? void 0 : _d.trim());
  if (metaUrl && /^https?:\/\//i.test(metaUrl)) {
    return metaUrl;
  }
  if (category === "auth") return buildDocsUrl("GP-101");
  if (category === "ssrf") return buildDocsUrl("GP-102");
  if (category === "injection") return buildDocsUrl("GP-103");
  if (category === "secrets") return buildDocsUrl("GP-104");
  return buildDocsUrl(encodeURIComponent(ruleId));
}
function formatSemgrepRuleName(checkId) {
  const shortId = checkId.split(".").pop() || checkId;
  return shortId.replace(/[-_]+/g, " ").replace(/\b\w/g, (ch) => ch.toUpperCase());
}
function normalizeSemgrepOutput(raw, rootDir, routes) {
  var _a, _b, _c, _d, _e, _f, _g, _h, _i;
  if (!raw || typeof raw !== "object") {
    return [];
  }
  const report = raw;
  if (!Array.isArray(report.results)) {
    return [];
  }
  const findings = [];
  for (const item of report.results) {
    if (!item || typeof item !== "object" || !item.path || !item.check_id) {
      continue;
    }
    const ruleId = item.check_id.trim();
    const { file, absoluteFile } = normalizeFilePath(item.path, rootDir);
    const line = typeof ((_a = item.start) == null ? void 0 : _a.line) === "number" && item.start.line > 0 ? item.start.line : 1;
    const column = typeof ((_b = item.start) == null ? void 0 : _b.col) === "number" && item.start.col > 0 ? item.start.col : 1;
    const message = ((_d = (_c = item.extra) == null ? void 0 : _c.message) == null ? void 0 : _d.trim()) || `Semgrep rule ${ruleId} triggered.`;
    const cweMeta = (_f = (_e = item.extra) == null ? void 0 : _e.metadata) == null ? void 0 : _f.cwe;
    const cweText = Array.isArray(cweMeta) ? cweMeta.join(" ") : String(cweMeta ?? "");
    const category = classifySemgrepCategory(ruleId, message, cweText);
    let severity = normalizeSeverity((_g = item.extra) == null ? void 0 : _g.severity, "MEDIUM");
    if (severity === "HIGH" && (category === "injection" || category === "secrets")) {
      severity = "CRITICAL";
    }
    const route = findEnclosingRouteForFile(routes, file, line);
    const docsUrl = inferSemgrepDocsUrl(ruleId, category, (_h = item.extra) == null ? void 0 : _h.metadata);
    findings.push({
      id: makeFindingId("semgrep", ruleId, file, line),
      source: "semgrep",
      ruleId,
      ruleName: formatSemgrepRuleName(ruleId),
      category,
      severity,
      file,
      absoluteFile,
      line,
      column,
      message,
      snippet: trimSnippet2(((_i = item.extra) == null ? void 0 : _i.lines) ?? ""),
      remediation: `Review ${file}:${line} and remediate per Semgrep rule ${ruleId}.`,
      docsUrl,
      ...route ? { route } : {}
    });
  }
  return findings;
}
function buildDedupKey(finding) {
  if (finding.category === "secrets" || finding.category === "injection" || finding.category === "ssrf" || finding.category === "auth") {
    return `${finding.file}::${finding.line}::${finding.category}`;
  }
  if (finding.category === "cve") {
    return `${finding.file}::cve::${finding.ruleId.toUpperCase()}`;
  }
  return `${finding.file}::${finding.line}::${finding.category}::${finding.ruleId.toLowerCase()}`;
}
function shouldPreferCandidate(existing, candidate) {
  if (existing.source === "native" && candidate.source !== "native") {
    return false;
  }
  if (candidate.source === "native" && existing.source !== "native") {
    return true;
  }
  const sevDiff = SEVERITY_RANK[candidate.severity] - SEVERITY_RANK[existing.severity];
  if (sevDiff !== 0) {
    return sevDiff > 0;
  }
  return SOURCE_PRIORITY[candidate.source] > SOURCE_PRIORITY[existing.source];
}
function deduplicateFindings(findings) {
  const byKey = /* @__PURE__ */ new Map();
  for (const finding of findings) {
    const key = buildDedupKey(finding);
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, { ...finding });
      continue;
    }
    const preferCandidate = shouldPreferCandidate(existing, finding);
    const winner = preferCandidate ? { ...finding } : { ...existing };
    const loser = preferCandidate ? existing : finding;
    if (SEVERITY_RANK[loser.severity] > SEVERITY_RANK[winner.severity]) {
      winner.severity = loser.severity;
    }
    if (!winner.route && loser.route) {
      winner.route = loser.route;
    }
    if (!winner.snippet && loser.snippet) {
      winner.snippet = loser.snippet;
    }
    const also = /* @__PURE__ */ new Set([
      ...existing.alsoDetectedBy ?? [],
      ...finding.alsoDetectedBy ?? []
    ]);
    if (loser.source !== winner.source) {
      also.add(loser.source);
    }
    also.delete(winner.source);
    if (also.size > 0) {
      winner.alsoDetectedBy = [...also];
    }
    byKey.set(key, winner);
  }
  return [...byKey.values()].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file) || a.line - b.line
  );
}
function normalizeAllFindings(appMap, externalResults) {
  const combined = [...normalizeNativeFindings(appMap)];
  for (const result of externalResults) {
    if (!result.ran || result.rawOutput === null || result.rawOutput === void 0) {
      continue;
    }
    if (result.engine === "gitleaks") {
      combined.push(...normalizeGitleaksOutput(result.rawOutput, appMap.rootDir, appMap.routes));
    } else if (result.engine === "trivy") {
      combined.push(...normalizeTrivyOutput(result.rawOutput, appMap.rootDir, appMap.routes));
    } else if (result.engine === "semgrep") {
      combined.push(...normalizeSemgrepOutput(result.rawOutput, appMap.rootDir, appMap.routes));
    }
  }
  return deduplicateFindings(combined);
}

// src/analyzer/chainGraph.ts
var SEVERITY_RANK2 = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1
};
var STAGE_ORDER = {
  entry: 1,
  exploit: 2,
  impact: 3
};
function categoryToStage(category) {
  switch (category) {
    case "auth":
      return "entry";
    case "secrets":
      return "impact";
    case "ssrf":
    case "injection":
    case "cve":
    case "misconfig":
    case "other":
      return "exploit";
  }
}
function getFindingSources(finding) {
  return [finding.source, ...finding.alsoDetectedBy ?? []];
}
function collectEngines(findings) {
  const ordered = [];
  for (const finding of findings) {
    for (const source of getFindingSources(finding)) {
      if (!ordered.includes(source)) {
        ordered.push(source);
      }
    }
  }
  return ordered;
}
function getServiceBucket(file) {
  const normalized = file.replace(/\\/g, "/");
  const monorepoMatch = normalized.match(/^((?:services|apps|packages|microservices)\/[^/]+)\//i);
  if (monorepoMatch) {
    return monorepoMatch[1];
  }
  return "root";
}
function describeEdge(from, to) {
  if (from.category === "auth" && to.category === "injection") {
    return "Unauthenticated caller reaches SQL/command injection sink";
  }
  if (from.category === "auth" && to.category === "ssrf") {
    return "Unauthenticated caller controls outbound request target";
  }
  if (from.category === "auth" && to.category === "cve") {
    return `Unauthenticated route runs on vulnerable dependency (${to.ruleId})`;
  }
  if (from.category === "auth" && to.category === "secrets") {
    return "Unauthenticated route exposes or uses hardcoded secret";
  }
  if (from.category === "cve" && to.category === "secrets") {
    return `Vulnerable dependency (${from.ruleId}) chained with exposed secret in same service`;
  }
  if (from.category === "ssrf" && to.category === "secrets") {
    return "SSRF pivot can leak internal credentials or exposed service secrets";
  }
  if (from.category === "injection" && to.category === "secrets") {
    return "Injection exploit enables credential and secret exfiltration";
  }
  if (from.category === "cve" && (to.category === "injection" || to.category === "ssrf")) {
    return `Vulnerable dependency (${from.ruleId}) compounds ${to.category} exploit surface`;
  }
  if ((from.category === "injection" || from.category === "ssrf") && to.category === "cve") {
    return `${from.category.toUpperCase()} sink paired with vulnerable dependency (${to.ruleId})`;
  }
  if (from.category === "ssrf" && to.category === "injection") {
    return "Chained outbound request and raw SQL execution in same scope";
  }
  if (from.category === to.category) {
    return `Additional ${to.category} sink in the same attack path`;
  }
  return `Flows from ${from.ruleId} (${from.source}) into ${to.ruleId} (${to.source})`;
}
function computeChainSeverity(findings, crossEngineMerged) {
  let maxSeverity = "LOW";
  for (const finding of findings) {
    if (SEVERITY_RANK2[finding.severity] > SEVERITY_RANK2[maxSeverity]) {
      maxSeverity = finding.severity;
    }
  }
  const hasAuthGap = findings.some((f) => f.category === "auth");
  const hasExploitSink = findings.some(
    (f) => f.category === "ssrf" || f.category === "injection" || f.category === "cve"
  );
  const hasSecrets = findings.some((f) => f.category === "secrets");
  if (crossEngineMerged && hasExploitSink && (hasSecrets || hasAuthGap)) {
    return { severity: "CRITICAL", escalated: true };
  }
  if (crossEngineMerged && findings.length > 1 && maxSeverity !== "CRITICAL") {
    return { severity: "CRITICAL", escalated: true };
  }
  if (hasAuthGap && hasExploitSink && maxSeverity !== "CRITICAL") {
    return { severity: "CRITICAL", escalated: true };
  }
  return { severity: maxSeverity, escalated: false };
}
function buildChainTitle(findings, scope, crossEngineMerged) {
  const categories = new Set(findings.map((f) => f.category));
  if (findings.length === 1) {
    return findings[0].ruleName;
  }
  if (crossEngineMerged) {
    if (categories.has("cve") && categories.has("secrets")) {
      return "Cross-Engine CVE + Exposed Secret Chain";
    }
    if (categories.has("injection") && categories.has("secrets")) {
      return "Cross-Engine SQLi/Injection + Exposed Secret Chain";
    }
    if (categories.has("ssrf") && categories.has("secrets")) {
      return "Cross-Engine SSRF + Exposed Secret Chain";
    }
    if (categories.has("cve") && (categories.has("injection") || categories.has("ssrf"))) {
      return "Cross-Engine CVE + Active Exploit Chain";
    }
    return `Cross-Engine Service Attack Chain (${findings.length} findings)`;
  }
  if (categories.has("auth") && categories.has("injection") && categories.has("ssrf")) {
    return "Unauthenticated Multi-Vector Exploit Chain (SSRF + SQLi)";
  }
  if (categories.has("auth") && categories.has("injection")) {
    return "Unauthenticated SQL Injection Chain";
  }
  if (categories.has("auth") && categories.has("ssrf")) {
    return "Unauthenticated SSRF Chain";
  }
  if (categories.has("auth") && categories.has("secrets")) {
    return "Unauthenticated Route with Hardcoded Secret";
  }
  if (categories.has("ssrf") && categories.has("secrets")) {
    return "SSRF + Hardcoded Credential Exposure Chain";
  }
  if (categories.has("injection") && categories.has("secrets")) {
    return "SQL Injection + Hardcoded Credential Chain";
  }
  if (categories.size === 1) {
    const only = findings[0];
    if (only.category === "cve") {
      return `Vulnerable Dependencies in ${only.file} (${findings.length} CVEs)`;
    }
    return `Multiple ${only.ruleName} Findings (${findings.length})`;
  }
  if (scope === "route") {
    return `Multi-Step Route Attack Chain (${findings.length} findings)`;
  }
  if (scope === "service") {
    return `Multi-Step Service Attack Chain (${findings.length} findings)`;
  }
  return `Multi-Step File Attack Chain (${findings.length} findings)`;
}
function buildAttackPath(orderedFindings, route) {
  const steps = [];
  if (route) {
    const hasMissingAuth = orderedFindings.some((f) => f.ruleId === "GP-101");
    const routeLabel = hasMissingAuth ? `${route.method} ${route.path} (no auth)` : `${route.method} ${route.path}`;
    steps.push(routeLabel);
  }
  const seenLabels = /* @__PURE__ */ new Set();
  for (const finding of orderedFindings) {
    if (route && finding.ruleId === "GP-101") {
      continue;
    }
    const sourceSuffix = finding.source === "native" ? "" : ` [${finding.source}]`;
    const stepLabel = `${finding.ruleId} ${finding.ruleName}${sourceSuffix}`;
    if (!seenLabels.has(stepLabel)) {
      seenLabels.add(stepLabel);
      steps.push(stepLabel);
    }
  }
  if (steps.length === 0 && orderedFindings.length > 0) {
    steps.push(`${orderedFindings[0].ruleId} ${orderedFindings[0].ruleName}`);
  }
  return steps.join(" -> ");
}
function getGroupKey(finding) {
  if (finding.route) {
    return {
      key: `route::${finding.file}::${finding.route.framework}::${finding.route.method}::${finding.route.path}`,
      scope: "route"
    };
  }
  return {
    key: `file::${finding.file}`,
    scope: "file"
  };
}
function hasDistinctEngineOverlap(a, b) {
  const enginesA = new Set(collectEngines(a.findings));
  const enginesB = new Set(collectEngines(b.findings));
  for (const eng of enginesB) {
    if (!enginesA.has(eng)) {
      return true;
    }
  }
  for (const eng of enginesA) {
    if (!enginesB.has(eng)) {
      return true;
    }
  }
  return false;
}
function mergeCrossEngineServiceGroups(groups) {
  const byService = /* @__PURE__ */ new Map();
  for (const group of groups) {
    const list = byService.get(group.serviceBucket);
    if (list) {
      list.push(group);
    } else {
      byService.set(group.serviceBucket, [group]);
    }
  }
  const output = [];
  for (const serviceGroups of byService.values()) {
    const consumed = /* @__PURE__ */ new Set();
    const exploitGroups = serviceGroups.filter(
      (g) => g.findings.some(
        (f) => f.category === "injection" || f.category === "ssrf" || f.category === "cve" && (f.severity === "CRITICAL" || f.severity === "HIGH")
      )
    );
    const secretGroups = serviceGroups.filter(
      (g) => g.scope === "file" && g.findings.every((f) => f.category === "secrets")
    );
    for (const secretGroup of secretGroups) {
      const compatibleExploit = exploitGroups.find(
        (exp) => !consumed.has(exp) && hasDistinctEngineOverlap(exp, secretGroup)
      );
      if (compatibleExploit) {
        compatibleExploit.findings.push(...secretGroup.findings);
        compatibleExploit.scope = "service";
        compatibleExploit.crossEngineMerged = true;
        consumed.add(secretGroup);
      }
    }
    const cveGroups = serviceGroups.filter(
      (g) => !consumed.has(g) && g.findings.some((f) => f.category === "cve" && (f.severity === "CRITICAL" || f.severity === "HIGH"))
    );
    const activeRouteExploitGroups = serviceGroups.filter(
      (g) => !consumed.has(g) && !cveGroups.includes(g) && g.findings.some(
        (f) => f.category === "injection" || f.category === "ssrf" || f.category === "auth"
      )
    );
    for (const cveGroup of cveGroups) {
      const compatibleRoute = activeRouteExploitGroups.find(
        (rg) => !consumed.has(rg) && hasDistinctEngineOverlap(rg, cveGroup)
      );
      if (compatibleRoute) {
        compatibleRoute.findings.push(...cveGroup.findings);
        compatibleRoute.scope = "service";
        compatibleRoute.crossEngineMerged = true;
        consumed.add(cveGroup);
      }
    }
    for (const group of serviceGroups) {
      if (!consumed.has(group)) {
        output.push(group);
      }
    }
  }
  return output;
}
function buildChainGraph(appMap, options = {}) {
  var _a;
  const normalizedFindings = options.findings ?? normalizeNativeFindings(appMap);
  const grouped = /* @__PURE__ */ new Map();
  for (const finding of normalizedFindings) {
    const { key, scope } = getGroupKey(finding);
    const existing = grouped.get(key);
    if (existing) {
      existing.findings.push(finding);
    } else {
      grouped.set(key, {
        scope,
        serviceBucket: getServiceBucket(finding.file),
        findings: [finding],
        crossEngineMerged: false
      });
    }
  }
  const mergedGroups = mergeCrossEngineServiceGroups([...grouped.values()]);
  const rawChains = [];
  for (const { scope, findings, crossEngineMerged } of mergedGroups) {
    const orderedFindings = [...findings].sort((a, b) => {
      const stageDiff = STAGE_ORDER[categoryToStage(a.category)] - STAGE_ORDER[categoryToStage(b.category)];
      if (stageDiff !== 0) {
        return stageDiff;
      }
      const fileDiff = a.file.localeCompare(b.file);
      if (fileDiff !== 0) {
        return fileDiff;
      }
      return a.line - b.line || a.column - b.column;
    });
    const nodes = orderedFindings.map((finding, idx) => ({
      id: `node-${idx + 1}`,
      stage: categoryToStage(finding.category),
      finding
    }));
    const edges = [];
    for (let i = 0; i < nodes.length - 1; i += 1) {
      edges.push({
        from: nodes[i].id,
        to: nodes[i + 1].id,
        label: describeEdge(nodes[i].finding, nodes[i + 1].finding)
      });
    }
    const { severity, escalated } = computeChainSeverity(orderedFindings, crossEngineMerged);
    const first = orderedFindings[0];
    const route = (_a = orderedFindings.find((f) => f.route)) == null ? void 0 : _a.route;
    const files = [...new Set(orderedFindings.map((f) => f.file))];
    const chainEngines = collectEngines(orderedFindings);
    const ruleIds = [];
    const docsUrls = [];
    for (const finding of orderedFindings) {
      if (!ruleIds.includes(finding.ruleId)) {
        ruleIds.push(finding.ruleId);
      }
      if (!docsUrls.includes(finding.docsUrl)) {
        docsUrls.push(finding.docsUrl);
      }
    }
    const primaryFinding = [...orderedFindings].sort(
      (a, b) => SEVERITY_RANK2[b.severity] - SEVERITY_RANK2[a.severity]
    )[0];
    rawChains.push({
      scope,
      title: buildChainTitle(orderedFindings, scope, crossEngineMerged),
      severity,
      escalated,
      file: first.file,
      absoluteFile: first.absoluteFile,
      files,
      engines: chainEngines,
      ...route ? { route } : {},
      ruleIds,
      primaryRuleId: primaryFinding.ruleId,
      primaryDocsUrl: primaryFinding.docsUrl,
      docsUrls,
      nodes,
      edges,
      findings: orderedFindings,
      attackPath: buildAttackPath(orderedFindings, route)
    });
  }
  rawChains.sort((a, b) => {
    const sevDiff = SEVERITY_RANK2[b.severity] - SEVERITY_RANK2[a.severity];
    if (sevDiff !== 0) {
      return sevDiff;
    }
    const multiDiff = (b.findings.length > 1 ? 1 : 0) - (a.findings.length > 1 ? 1 : 0);
    if (multiDiff !== 0) {
      return multiDiff;
    }
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) {
      return fileDiff;
    }
    return a.findings[0].line - b.findings[0].line;
  });
  const chains = rawChains.map((chain, index) => ({
    id: `CHAIN-${String(index + 1).padStart(3, "0")}`,
    ...chain
  }));
  const bySeverity = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0
  };
  for (const chain of chains) {
    bySeverity[chain.severity] += 1;
  }
  const reportEngines = options.engines && options.engines.length > 0 ? [...new Set(options.engines)] : ["native", ...collectEngines(normalizedFindings).filter((e) => e !== "native")];
  return {
    rootDir: appMap.rootDir,
    engines: reportEngines,
    totalFiles: appMap.summary.totalFiles,
    totalRoutes: appMap.summary.totalRoutes,
    totalFindings: normalizedFindings.length,
    totalChains: chains.length,
    multiStepChains: chains.filter((c) => c.findings.length > 1).length,
    chains,
    bySeverity
  };
}

// src/reporter/terminal.ts
import chalk from "chalk";
var ANSI_REGEX = /\u001b\[[0-9;]*m/g;
function stripAnsi(text) {
  return text.replace(ANSI_REGEX, "");
}
function padCell(text, width) {
  const visibleLength = stripAnsi(text).length;
  if (visibleLength >= width) {
    return text;
  }
  return `${text}${" ".repeat(width - visibleLength)}`;
}
function truncatePlain(text, maxLength) {
  if (text.length <= maxLength) {
    return text;
  }
  return `${text.slice(0, maxLength - 1)}\u2026`;
}
function formatSeverityBadge(severity, escalated = false) {
  const suffix = escalated ? "*" : "";
  switch (severity) {
    case "CRITICAL":
      return chalk.bgRed.white.bold(` CRITICAL${suffix} `);
    case "HIGH":
      return chalk.red.bold(`HIGH${suffix}`);
    case "MEDIUM":
      return chalk.yellow.bold(`MEDIUM${suffix}`);
    case "LOW":
      return chalk.blue.bold(`LOW${suffix}`);
  }
}
function formatTarget(chain) {
  var _a;
  if (chain.route) {
    return `${chain.route.method} ${chain.route.path}`;
  }
  if (chain.files.length > 1) {
    return `${chain.files[0]} (+${chain.files.length - 1})`;
  }
  const line = (_a = chain.findings[0]) == null ? void 0 : _a.line;
  return line ? `${chain.file}:${line}` : chain.file;
}
function formatEnginesList(engines) {
  const list = engines.length > 0 ? engines : ["native"];
  return list.map((engine) => chalk.cyan(engine)).join(chalk.dim(" \xB7 "));
}
function renderSummaryTable(chains) {
  const headers = ["ID", "Severity", "Rules", "Target", "Attack Chain", "Fix Link"];
  const rows = chains.map((chain) => [
    chalk.bold.cyan(chain.id),
    formatSeverityBadge(chain.severity, chain.escalated),
    chalk.yellow(truncatePlain(chain.ruleIds.join(" -> "), 34)),
    chalk.white(truncatePlain(formatTarget(chain), 28)),
    chalk.white(truncatePlain(chain.title, 38)),
    chalk.blue.underline(chain.primaryDocsUrl)
  ]);
  const widths = headers.map((header, colIdx) => {
    let max = header.length;
    for (const row of rows) {
      const len = stripAnsi(row[colIdx]).length;
      if (len > max) {
        max = len;
      }
    }
    return max;
  });
  const makeBorder = (left, mid, right) => chalk.dim(`${left}${widths.map((w) => "\u2500".repeat(w + 2)).join(mid)}${right}`);
  const formatRow = (cells, isHeader = false) => {
    const formatted = cells.map((cell, idx) => {
      const styled = isHeader ? chalk.bold.white(cell) : cell;
      return ` ${padCell(styled, widths[idx])} `;
    });
    return `${chalk.dim("\u2502")}${formatted.join(chalk.dim("\u2502"))}${chalk.dim("\u2502")}`;
  };
  const lines = [
    makeBorder("\u250C", "\u252C", "\u2510"),
    formatRow(headers, true),
    makeBorder("\u251C", "\u253C", "\u2524"),
    ...rows.map((row) => formatRow(row)),
    makeBorder("\u2514", "\u2534", "\u2518")
  ];
  return lines.join("\n");
}
function renderChainDetails(chains) {
  const blocks = [];
  for (const chain of chains) {
    const lines = [];
    const scopeLabel = chain.route ? `${chain.route.framework} ${chain.route.method} ${chain.route.path}` : chain.files.join(", ");
    lines.push(
      `${chalk.bold.cyan(chain.id)} ${formatSeverityBadge(chain.severity, chain.escalated)} ${chalk.bold.white(chain.title)}`
    );
    lines.push(
      `  ${chalk.dim("Scope:")}   ${chalk.white(scopeLabel)} ${chalk.dim(`(${chain.scope} \xB7 ${chain.engines.join(" + ")})`)}`
    );
    lines.push(`  ${chalk.dim("Path:")}    ${chalk.magenta(chain.attackPath)}`);
    for (let i = 0; i < chain.nodes.length; i += 1) {
      const node = chain.nodes[i];
      const f = node.finding;
      const isLast = i === chain.nodes.length - 1;
      const prefix = isLast ? "\u2514\u2500" : "\u251C\u2500";
      const contPrefix = isLast ? "   " : "\u2502  ";
      const corroborated = f.alsoDetectedBy && f.alsoDetectedBy.length > 0 ? chalk.dim(` (+${f.alsoDetectedBy.join(", ")})`) : "";
      lines.push(
        `  ${chalk.dim(prefix)} [${chalk.cyan(`${node.stage}/${f.source}`)}] ${chalk.bold(f.ruleId)} ${f.ruleName}${corroborated} ${chalk.dim(`(${f.file}:${f.line})`)}`
      );
      if (f.snippet) {
        lines.push(`  ${chalk.dim(contPrefix)} ${chalk.gray(f.snippet)}`);
      }
      if (f.source !== "native" && f.remediation) {
        lines.push(`  ${chalk.dim(contPrefix)} ${chalk.dim("Remediation:")} ${chalk.white(f.remediation)}`);
      }
      const edge = chain.edges[i];
      if (edge) {
        lines.push(`  ${chalk.dim("\u2502  ")} ${chalk.dim(`\u21B3 ${edge.label}`)}`);
      }
    }
    lines.push(
      `  ${chalk.dim("Fix:")}     ${chain.docsUrls.map((url) => chalk.blue.underline(url)).join(chalk.dim(", "))}`
    );
    blocks.push(lines.join("\n"));
  }
  return blocks.join("\n\n");
}
function formatTerminalReport(report, options = {}) {
  const sections = [];
  const sevParts = [
    chalk.red.bold(`${report.bySeverity.CRITICAL} CRITICAL`),
    chalk.yellow.bold(`${report.bySeverity.HIGH} HIGH`),
    chalk.cyan(`${report.bySeverity.MEDIUM} MEDIUM`),
    chalk.blue(`${report.bySeverity.LOW} LOW`)
  ].join(chalk.dim(" | "));
  sections.push(
    [
      chalk.bold.white("Attack Chain Summary"),
      `${chalk.dim("Engines:")} ${formatEnginesList(report.engines)}`,
      `${chalk.dim("Scanned:")} ${chalk.white(String(report.totalFiles))} JS/TS file(s), ${chalk.white(String(report.totalRoutes))} route(s)`,
      `${chalk.dim("Chains:")}  ${chalk.white(String(report.totalChains))} chain(s) (${chalk.white(String(report.multiStepChains))} multi-step) linked from ${chalk.white(String(report.totalFindings))} finding(s)`,
      `${chalk.dim("Risk:")}    ${sevParts}`
    ].join("\n")
  );
  if (report.chains.length === 0) {
    sections.push(chalk.green("No attack chains or vulnerabilities detected."));
    return sections.join("\n\n");
  }
  sections.push(renderSummaryTable(report.chains));
  sections.push(renderChainDetails(report.chains));
  if (report.chains.some((c) => c.escalated)) {
    sections.push(
      chalk.dim(
        "* Severity escalated to CRITICAL due to an unauthenticated entry point or cross-engine exploit chaining with an exposed secret/CVE."
      )
    );
  }
  if (!options.fixMode) {
    const targetHint = options.targetArg && options.targetArg !== "." ? ` ${options.targetArg}` : "";
    sections.push(
      chalk.yellow(
        `Tip: Run \`ghostpatch scan${targetHint} --fix\` to apply safe local JS/TS patches and view polyglot remediation guidance.`
      )
    );
  }
  return sections.join("\n\n");
}
function printTerminalReport(report, options = {}) {
  console.log(`
${formatTerminalReport(report, options)}
`);
}
function formatDepsStatus(statuses) {
  const lines = [
    chalk.bold.white("GhostPatch Scanner Engine Dependencies"),
    "",
    `  ${chalk.green("\u2713")} ${chalk.bold("native")}    ${chalk.green("installed")}  ${chalk.dim("(built-in JS/TS route, SSRF, SQLi & secret scanner)")}`
  ];
  let installedExternal = 0;
  for (const status of statuses) {
    const name = status.engine.padEnd(9);
    if (status.installed && status.binaryPath) {
      installedExternal += 1;
      const where = status.source === "cache" ? "~/.ghostpatch/bin" : "PATH";
      lines.push(
        `  ${chalk.green("\u2713")} ${chalk.bold(name)} ${chalk.green("installed")}  ${chalk.dim(`(${where}: ${status.binaryPath})`)}`
      );
    } else {
      lines.push(
        `  ${chalk.yellow("\u2717")} ${chalk.bold(name)} ${chalk.yellow("missing")}    ${chalk.dim("Install:")} ${chalk.cyan(status.installHint)}`
      );
    }
  }
  lines.push("");
  if (installedExternal === 0) {
    lines.push(
      chalk.dim(
        "No external engines installed \u2014 GhostPatch gracefully falls back to its built-in native scanner."
      )
    );
  } else {
    lines.push(
      chalk.green(
        `Ready: native + ${installedExternal} external engine(s) will run in parallel during \`ghostpatch scan\`.`
      )
    );
  }
  return lines.join("\n");
}
function printDepsStatus(statuses) {
  console.log(`
${formatDepsStatus(statuses)}
`);
}

// src/reporter/patch.ts
import { existsSync as existsSync3, readFileSync as readFileSync2, writeFileSync } from "fs";
import { extname as extname2 } from "path";
import chalk2 from "chalk";
var PATCHABLE_EXTENSIONS = /* @__PURE__ */ new Set([".ts", ".js", ".tsx", ".jsx"]);
var PATCHABLE_NATIVE_RULES = /* @__PURE__ */ new Set(["GP-101", "GP-102", "GP-103", "GP-104"]);
function isAutoPatchableFinding(finding) {
  if (finding.source !== "native") {
    return false;
  }
  if (!PATCHABLE_NATIVE_RULES.has(finding.ruleId)) {
    return false;
  }
  const ext = extname2(finding.absoluteFile).toLowerCase();
  return PATCHABLE_EXTENSIONS.has(ext) && existsSync3(finding.absoluteFile);
}
function toEnvVarName(identifier) {
  return identifier.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[^A-Za-z0-9_]/g, "_").toUpperCase();
}
function isTypeScriptFile(filePath) {
  const ext = extname2(filePath).toLowerCase();
  return ext === ".ts" || ext === ".tsx";
}
function splitTopLevelPlus(expr) {
  const parts = [];
  let current = "";
  let quote = null;
  let depthParen = 0;
  let depthBracket = 0;
  let depthBrace = 0;
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i];
    if (quote !== null) {
      current += ch;
      if (ch === "\\" && i + 1 < expr.length) {
        current += expr[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "(") depthParen += 1;
    else if (ch === ")") depthParen -= 1;
    else if (ch === "[") depthBracket += 1;
    else if (ch === "]") depthBracket -= 1;
    else if (ch === "{") depthBrace += 1;
    else if (ch === "}") depthBrace -= 1;
    if (ch === "+" && depthParen === 0 && depthBracket === 0 && depthBrace === 0) {
      parts.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim().length > 0) {
    parts.push(current.trim());
  }
  return parts;
}
function unquoteJsString(token) {
  if (token.startsWith('"') && token.endsWith('"') || token.startsWith("'") && token.endsWith("'")) {
    return token.slice(1, -1);
  }
  return null;
}
function escapeSingleQuoted(text) {
  return text.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}
function parameterizeTemplateSql(templateBody) {
  const params = [];
  let paramIndex = 0;
  const sql = templateBody.replace(/'?\$\{([^}]+)\}'?/g, (_match, expr) => {
    paramIndex += 1;
    params.push(expr.trim());
    return `$${paramIndex}`;
  });
  if (params.length === 0) {
    return null;
  }
  return { sql, params };
}
function parameterizeConcatSql(concatExpr) {
  const parts = splitTopLevelPlus(concatExpr);
  if (parts.length < 2) {
    return null;
  }
  let sql = "";
  const params = [];
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    const literal = unquoteJsString(part);
    if (literal !== null) {
      sql += literal;
    } else {
      const nextPart = i + 1 < parts.length ? unquoteJsString(parts[i + 1]) : null;
      if (sql.endsWith("'") && nextPart !== null && nextPart.startsWith("'")) {
        sql = sql.slice(0, -1);
        parts[i + 1] = JSON.stringify(nextPart.slice(1));
      }
      params.push(part);
      sql += `$${params.length}`;
    }
  }
  if (params.length === 0) {
    return null;
  }
  return { sql, params };
}
function patchHardcodedSecretLine(line) {
  const assignMatch = line.match(
    /^(\s*(?:export\s+)?(?:const|let|var)?\s*(?:[\w$.]+\.)?([A-Za-z0-9_]+)\s*[:=]\s*)(['"`])([^'"`\r\n]+)\3(.*)$/
  );
  if (assignMatch) {
    const [, prefix, varName, , , suffix] = assignMatch;
    const envVar = toEnvVarName(varName);
    return {
      patched: `${prefix}process.env.${envVar} ?? ''${suffix}`,
      description: `Replaced hardcoded secret in ${varName} with process.env.${envVar}`
    };
  }
  const tokenMatch = line.match(
    /(['"`])((?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|(?:sk|rk)_live_[0-9a-zA-Z]{24,}|xox[baprs]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_-]{35}))\1/
  );
  if (tokenMatch) {
    return {
      patched: line.replace(tokenMatch[0], "process.env.GHOSTPATCH_SECRET ?? ''"),
      description: "Replaced hardcoded provider secret with process.env.GHOSTPATCH_SECRET"
    };
  }
  return null;
}
function patchRawSqlLines(lines, lineIndex) {
  const line = lines[lineIndex];
  if (/\.\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/.test(line)) {
    lines[lineIndex] = line.replace(/\.\$queryRawUnsafe\s*\(/g, ".$queryRaw(").replace(/\.\$executeRawUnsafe\s*\(/g, ".$executeRaw(");
    return { description: "Switched unsafe raw Prisma call to parameterized raw helper" };
  }
  const inlineTemplateMatch = line.match(
    /(\.(?:query|execute|exec|all|get|run)\s*\(\s*)`([^`]*\$\{[^`]*)`(\s*\))/
  );
  if (inlineTemplateMatch) {
    const [, before, templateBody, after] = inlineTemplateMatch;
    const result = parameterizeTemplateSql(templateBody);
    if (result) {
      const replacement = `${before}'${escapeSingleQuoted(result.sql)}', [${result.params.join(", ")}]${after}`;
      lines[lineIndex] = line.replace(inlineTemplateMatch[0], replacement);
      return { description: "Converted interpolated SQL query to parameterized placeholders" };
    }
  }
  const inlineConcatMatch = line.match(
    /(\.(?:query|execute|exec|all|get|run)\s*\(\s*)([^)]+\+[^)]+)(\s*\))/
  );
  if (inlineConcatMatch) {
    const [, before, concatExpr, after] = inlineConcatMatch;
    const result = parameterizeConcatSql(concatExpr);
    if (result) {
      const replacement = `${before}'${escapeSingleQuoted(result.sql)}', [${result.params.join(", ")}]${after}`;
      lines[lineIndex] = line.replace(inlineConcatMatch[0], replacement);
      return { description: "Converted concatenated SQL query to parameterized placeholders" };
    }
  }
  const varAssignMatch = line.match(/^(\s*(?:const|let|var)\s+(\w+)\s*=\s*)(.+?)(;?\s*)$/);
  if (varAssignMatch) {
    const [, prefix, varName, rhs, trailing] = varAssignMatch;
    const trimmedRhs = rhs.trim();
    let result = null;
    if (trimmedRhs.startsWith("`") && trimmedRhs.endsWith("`")) {
      result = parameterizeTemplateSql(trimmedRhs.slice(1, -1));
    } else if (trimmedRhs.includes("+")) {
      result = parameterizeConcatSql(trimmedRhs);
    }
    if (result) {
      const paramsVar = `${varName}Params`;
      const semi = trailing.trim().startsWith(";") ? ";" : ";";
      lines[lineIndex] = `${prefix}'${escapeSingleQuoted(result.sql)}'${semi} const ${paramsVar} = [${result.params.join(", ")}];`;
      const usageRegex = new RegExp(
        `(\\.(?:query|execute|exec|all|get|run)\\s*\\(\\s*)${varName}(\\s*\\))`
      );
      for (let lookahead = lineIndex + 1; lookahead < Math.min(lines.length, lineIndex + 6); lookahead += 1) {
        if (usageRegex.test(lines[lookahead])) {
          lines[lookahead] = lines[lookahead].replace(usageRegex, `$1${varName}, ${paramsVar}$2`);
          break;
        }
      }
      return {
        description: `Converted ${varName} SQL string to parameterized query with ${paramsVar}`
      };
    }
  }
  return null;
}
function extractCallFirstArgSpan(line, openParenIndex) {
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let quote = null;
  let argEnd = -1;
  for (let i = openParenIndex + 1; i < line.length; i += 1) {
    const ch = line[i];
    if (quote !== null) {
      if (ch === "\\") {
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "(") {
      depthParen += 1;
    } else if (ch === ")") {
      if (depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
        argEnd = i;
        break;
      }
      depthParen -= 1;
    } else if (ch === "{") {
      depthBrace += 1;
    } else if (ch === "}") {
      depthBrace -= 1;
    } else if (ch === "[") {
      depthBracket += 1;
    } else if (ch === "]") {
      depthBracket -= 1;
    } else if (ch === "," && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
      argEnd = i;
      break;
    }
  }
  if (argEnd === -1) {
    return null;
  }
  let start = openParenIndex + 1;
  let end = argEnd;
  while (start < end && /\s/.test(line[start])) start += 1;
  while (end > start && /\s/.test(line[end - 1])) end -= 1;
  if (start >= end) {
    return null;
  }
  return { start, end, text: line.slice(start, end) };
}
function extractObjectPropValueSpan(line, valueStart) {
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let quote = null;
  let valEnd = -1;
  for (let i = valueStart; i < line.length; i += 1) {
    const ch = line[i];
    if (quote !== null) {
      if (ch === "\\") {
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "(") depthParen += 1;
    else if (ch === ")") depthParen -= 1;
    else if (ch === "{") depthBrace += 1;
    else if (ch === "}") {
      if (depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
        valEnd = i;
        break;
      }
      depthBrace -= 1;
    } else if (ch === "[") depthBracket += 1;
    else if (ch === "]") depthBracket -= 1;
    else if (ch === "," && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
      valEnd = i;
      break;
    }
  }
  if (valEnd === -1) {
    return null;
  }
  let start = valueStart;
  let end = valEnd;
  while (start < end && /\s/.test(line[start])) start += 1;
  while (end > start && /\s/.test(line[end - 1])) end -= 1;
  if (start >= end) {
    return null;
  }
  return { start, end, text: line.slice(start, end) };
}
function isStaticOrSafeTarget(target) {
  const trimmed = target.trim();
  return /^['"][^'"]*['"]$/.test(trimmed) || /^`[^`$]*`$/.test(trimmed) || /^(?:assertSafe[A-Za-z0-9_]*|isSafeUrl|validateUrl)\s*\(/.test(trimmed);
}
function patchSsrfLine(line) {
  if (/\bassertSafe[A-Za-z0-9_]*\s*\(/.test(line)) {
    return null;
  }
  const fetchMatch = /\bfetch\s*\(/.exec(line);
  if (fetchMatch) {
    const openParen = fetchMatch.index + fetchMatch[0].length - 1;
    const span = extractCallFirstArgSpan(line, openParen);
    if (span && !isStaticOrSafeTarget(span.text)) {
      const patched = `${line.slice(0, span.start)}assertSafeUrl(${span.text})${line.slice(span.end)}`;
      return {
        patched,
        description: `Wrapped fetch() target "${span.text}" with assertSafeUrl() allowlist validation`
      };
    }
  }
  if (/\baxios\b/.test(line)) {
    const urlPropMatch = /\burl\s*:\s*/.exec(line);
    if (urlPropMatch) {
      const span = extractObjectPropValueSpan(line, urlPropMatch.index + urlPropMatch[0].length);
      if (span && !isStaticOrSafeTarget(span.text)) {
        const patched = `${line.slice(0, span.start)}assertSafeUrl(${span.text})${line.slice(span.end)}`;
        return {
          patched,
          description: `Wrapped axios url "${span.text}" with assertSafeUrl() allowlist validation`
        };
      }
    }
  }
  const axiosCallMatch = /\baxios(?:\.(?:get|post|put|patch|delete|head|options|request))?\s*\(/.exec(line);
  if (axiosCallMatch) {
    const openParen = axiosCallMatch.index + axiosCallMatch[0].length - 1;
    const span = extractCallFirstArgSpan(line, openParen);
    if (span && !span.text.startsWith("{") && !isStaticOrSafeTarget(span.text)) {
      const patched = `${line.slice(0, span.start)}assertSafeUrl(${span.text})${line.slice(span.end)}`;
      return {
        patched,
        description: `Wrapped axios target "${span.text}" with assertSafeUrl() allowlist validation`
      };
    }
  }
  return null;
}
function insertAuthGuard(lines, finding, isTs) {
  var _a, _b, _c, _d, _e, _f;
  const startIndex = Math.max(0, finding.line - 1);
  let braceLineIndex = -1;
  for (let i = startIndex; i < Math.min(lines.length, startIndex + 5); i += 1) {
    if (lines[i].includes("{")) {
      braceLineIndex = i;
      break;
    }
  }
  if (braceLineIndex === -1) {
    return null;
  }
  const headerLine = lines[braceLineIndex];
  const baseIndent = ((_a = headerLine.match(/^(\s*)/)) == null ? void 0 : _a[1]) ?? "";
  const bodyIndent = `${baseIndent}  `;
  const framework = ((_b = finding.route) == null ? void 0 : _b.framework) ?? "express";
  if (framework === "nextjs-app") {
    let reqParam2 = "request";
    const emptySigMatch = headerLine.match(
      /(export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*)\(\s*\)/
    );
    if (emptySigMatch) {
      const typedParam = isTs ? "request: Request" : "request";
      lines[braceLineIndex] = headerLine.replace(emptySigMatch[0], `${emptySigMatch[1]}(${typedParam})`);
    } else {
      const paramMatch2 = headerLine.match(/\(\s*(\w+)/);
      if (paramMatch2) {
        reqParam2 = paramMatch2[1];
      }
    }
    const guardLine2 = `${bodyIndent}if (!${reqParam2}.headers.get('authorization')) { return Response.json({ error: 'Unauthorized' }, { status: 401 }); }`;
    lines.splice(braceLineIndex + 1, 0, guardLine2);
    return {
      description: `Added authorization header check to ${((_c = finding.route) == null ? void 0 : _c.method) ?? "route"} ${((_d = finding.route) == null ? void 0 : _d.path) ?? ""}`.trim()
    };
  }
  let reqParam = "req";
  let resParam = "res";
  const paramMatch = headerLine.match(/\(\s*([A-Za-z_$][\w$]*)\s*(?::[^,)]+)?,\s*([A-Za-z_$][\w$]*)/);
  if (paramMatch) {
    reqParam = paramMatch[1];
    resParam = paramMatch[2];
    if (reqParam === "_req") {
      lines[braceLineIndex] = headerLine.replace(/\b_req\b/, "req");
      reqParam = "req";
    }
  }
  const guardLine = `${bodyIndent}if (!${reqParam}.headers.authorization) { return ${resParam}.status(401).json({ error: 'Unauthorized' }); }`;
  lines.splice(braceLineIndex + 1, 0, guardLine);
  return {
    description: `Added authorization header guard to ${((_e = finding.route) == null ? void 0 : _e.method) ?? "route"} ${((_f = finding.route) == null ? void 0 : _f.path) ?? ""}`.trim()
  };
}
function injectSafeUrlHelper(lines, isTs) {
  const joined = lines.join("\n");
  if (/\bfunction\s+assertSafeUrl\b/.test(joined)) {
    return;
  }
  let insertIndex = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith("import ") || trimmed.startsWith("const ") && trimmed.includes("require(")) {
      insertIndex = i + 1;
    } else if (trimmed.length > 0 && !trimmed.startsWith("//") && !trimmed.startsWith("/*")) {
      break;
    }
  }
  const helperLines = isTs ? [
    "",
    "// TODO: Configure trusted outbound hostnames via process.env.ALLOWED_HOSTS (comma-separated)",
    "const ALLOWED_HOSTS = new Set<string>((process.env.ALLOWED_HOSTS ?? '').split(',').map((h) => h.trim()).filter(Boolean));",
    "function assertSafeUrl<T extends string | URL | Request>(input: T): T {",
    "  const rawUrl = input instanceof Request ? input.url : input instanceof URL ? input.toString() : input;",
    "  try {",
    "    const parsed = new URL(rawUrl);",
    "    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {",
    "      throw new Error(`Blocked unsupported outbound protocol: ${parsed.protocol}`);",
    "    }",
    "    if (ALLOWED_HOSTS.size > 0 && !ALLOWED_HOSTS.has(parsed.hostname)) {",
    "      throw new Error(`Blocked outbound request to disallowed host: ${parsed.hostname}`);",
    "    }",
    "  } catch (err) {",
    "    if (err instanceof Error && err.message.startsWith('Blocked ')) {",
    "      throw err;",
    "    }",
    "    // Relative or non-standard URL \u2014 review manually if derived from user input",
    "  }",
    "  return input;",
    "}"
  ] : [
    "",
    "// TODO: Configure trusted outbound hostnames via process.env.ALLOWED_HOSTS (comma-separated)",
    "const ALLOWED_HOSTS = new Set((process.env.ALLOWED_HOSTS ?? '').split(',').map((h) => h.trim()).filter(Boolean));",
    "function assertSafeUrl(input) {",
    "  const rawUrl = typeof Request !== 'undefined' && input instanceof Request ? input.url : input instanceof URL ? input.toString() : input;",
    "  try {",
    "    const parsed = new URL(rawUrl);",
    "    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {",
    "      throw new Error(`Blocked unsupported outbound protocol: ${parsed.protocol}`);",
    "    }",
    "    if (ALLOWED_HOSTS.size > 0 && !ALLOWED_HOSTS.has(parsed.hostname)) {",
    "      throw new Error(`Blocked outbound request to disallowed host: ${parsed.hostname}`);",
    "    }",
    "  } catch (err) {",
    "    if (err instanceof Error && err.message.startsWith('Blocked ')) {",
    "      throw err;",
    "    }",
    "    // Relative or non-standard URL \u2014 review manually if derived from user input",
    "  }",
    "  return input;",
    "}"
  ];
  lines.splice(insertIndex, 0, ...helperLines);
}
function computeLineDiffOps(oldLines, newLines) {
  const m = oldLines.length;
  const n = newLines.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i2 = m - 1; i2 >= 0; i2 -= 1) {
    for (let j2 = n - 1; j2 >= 0; j2 -= 1) {
      if (oldLines[i2] === newLines[j2]) {
        dp[i2][j2] = dp[i2 + 1][j2 + 1] + 1;
      } else {
        dp[i2][j2] = Math.max(dp[i2 + 1][j2], dp[i2][j2 + 1]);
      }
    }
  }
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (oldLines[i] === newLines[j]) {
      ops.push({ type: "equal", line: oldLines[i], oldLine: i + 1, newLine: j + 1 });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: "delete", line: oldLines[i], oldLine: i + 1, newLine: j + 1 });
      i += 1;
    } else {
      ops.push({ type: "insert", line: newLines[j], oldLine: i + 1, newLine: j + 1 });
      j += 1;
    }
  }
  while (i < m) {
    ops.push({ type: "delete", line: oldLines[i], oldLine: i + 1, newLine: j + 1 });
    i += 1;
  }
  while (j < n) {
    ops.push({ type: "insert", line: newLines[j], oldLine: i + 1, newLine: j + 1 });
    j += 1;
  }
  return ops;
}
function formatUnifiedDiff(filePath, original, patched, contextLines = 2) {
  if (original === patched) {
    return "";
  }
  const oldLines = original.split(/\r?\n/);
  const newLines = patched.split(/\r?\n/);
  const ops = computeLineDiffOps(oldLines, newLines);
  const changeIndices = [];
  for (let idx = 0; idx < ops.length; idx += 1) {
    if (ops[idx].type !== "equal") {
      changeIndices.push(idx);
    }
  }
  if (changeIndices.length === 0) {
    return "";
  }
  const hunks = [];
  let hunkStart = Math.max(0, changeIndices[0] - contextLines);
  let hunkEnd = Math.min(ops.length - 1, changeIndices[0] + contextLines);
  for (let k = 1; k < changeIndices.length; k += 1) {
    const nextStart = Math.max(0, changeIndices[k] - contextLines);
    const nextEnd = Math.min(ops.length - 1, changeIndices[k] + contextLines);
    if (nextStart <= hunkEnd + 1) {
      hunkEnd = Math.max(hunkEnd, nextEnd);
    } else {
      hunks.push({ start: hunkStart, end: hunkEnd });
      hunkStart = nextStart;
      hunkEnd = nextEnd;
    }
  }
  hunks.push({ start: hunkStart, end: hunkEnd });
  const normalizedPath = filePath.replace(/\\/g, "/");
  const output = [`--- a/${normalizedPath}`, `+++ b/${normalizedPath}`];
  for (const hunk of hunks) {
    const slice = ops.slice(hunk.start, hunk.end + 1);
    const oldStart = slice[0].oldLine;
    const newStart = slice[0].newLine;
    const oldCount = slice.filter((op) => op.type !== "insert").length;
    const newCount = slice.filter((op) => op.type !== "delete").length;
    output.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (const op of slice) {
      if (op.type === "equal") {
        output.push(` ${op.line}`);
      } else if (op.type === "delete") {
        output.push(`-${op.line}`);
      } else {
        output.push(`+${op.line}`);
      }
    }
  }
  return output.join("\n");
}
function formatColoredDiff(patch) {
  const lines = patch.unifiedDiff.split("\n");
  return lines.map((line) => {
    if (line.startsWith("--- ") || line.startsWith("+++ ")) {
      return chalk2.bold.white(line);
    }
    if (line.startsWith("@@ ")) {
      return chalk2.cyan(line);
    }
    if (line.startsWith("+")) {
      return chalk2.green(line);
    }
    if (line.startsWith("-")) {
      return chalk2.red(line);
    }
    return chalk2.dim(line);
  }).join("\n");
}
function generatePatches(report) {
  const findingsByFile = /* @__PURE__ */ new Map();
  for (const chain of report.chains) {
    for (const finding of chain.findings) {
      if (!isAutoPatchableFinding(finding)) {
        continue;
      }
      const entry = findingsByFile.get(finding.absoluteFile);
      if (entry) {
        entry.findings.push(finding);
      } else {
        findingsByFile.set(finding.absoluteFile, {
          file: finding.file,
          absoluteFile: finding.absoluteFile,
          findings: [finding]
        });
      }
    }
  }
  const patches = [];
  for (const { file, absoluteFile, findings } of findingsByFile.values()) {
    const originalContent = readFileSync2(absoluteFile, "utf8");
    const eol = originalContent.includes("\r\n") ? "\r\n" : "\n";
    const lines = originalContent.split(/\r?\n/);
    const isTs = isTypeScriptFile(absoluteFile);
    const changes = [];
    let needsSafeUrlHelper = false;
    for (const finding of findings) {
      const idx = finding.line - 1;
      if (idx < 0 || idx >= lines.length) {
        continue;
      }
      if (finding.ruleId === "GP-104") {
        const result = patchHardcodedSecretLine(lines[idx]);
        if (result) {
          lines[idx] = result.patched;
          changes.push({ ruleId: finding.ruleId, line: finding.line, description: result.description });
        }
      } else if (finding.ruleId === "GP-103") {
        const result = patchRawSqlLines(lines, idx);
        if (result) {
          changes.push({ ruleId: finding.ruleId, line: finding.line, description: result.description });
        }
      } else if (finding.ruleId === "GP-102") {
        const result = patchSsrfLine(lines[idx]);
        if (result) {
          lines[idx] = result.patched;
          needsSafeUrlHelper = true;
          changes.push({ ruleId: finding.ruleId, line: finding.line, description: result.description });
        }
      }
    }
    const authFindings = findings.filter((f) => f.ruleId === "GP-101").sort((a, b) => b.line - a.line);
    for (const finding of authFindings) {
      const result = insertAuthGuard(lines, finding, isTs);
      if (result) {
        changes.push({ ruleId: finding.ruleId, line: finding.line, description: result.description });
      }
    }
    if (needsSafeUrlHelper) {
      injectSafeUrlHelper(lines, isTs);
    }
    const patchedContent = lines.join(eol);
    if (patchedContent !== originalContent && changes.length > 0) {
      changes.sort((a, b) => a.line - b.line);
      patches.push({
        file,
        absoluteFile,
        originalContent,
        patchedContent,
        unifiedDiff: formatUnifiedDiff(file, originalContent, patchedContent),
        changes
      });
    }
  }
  return patches;
}
function applyPatches(patches) {
  const appliedFiles = [];
  let totalChanges = 0;
  for (const patch of patches) {
    writeFileSync(patch.absoluteFile, patch.patchedContent, "utf8");
    appliedFiles.push(patch.file);
    totalChanges += patch.changes.length;
  }
  return {
    appliedFiles,
    totalFilesPatched: appliedFiles.length,
    totalChanges
  };
}
function collectManualRemediations(report) {
  const items = [];
  const seen = /* @__PURE__ */ new Set();
  for (const chain of report.chains) {
    for (const finding of chain.findings) {
      if (isAutoPatchableFinding(finding)) {
        continue;
      }
      const key = `${finding.source}:${finding.ruleId}:${finding.file}:${finding.line}`;
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      items.push({
        source: finding.source,
        ruleId: finding.ruleId,
        ruleName: finding.ruleName,
        file: finding.file,
        line: finding.line,
        remediation: finding.remediation,
        docsUrl: finding.docsUrl
      });
    }
  }
  return items;
}
function printManualRemediations(items) {
  if (items.length === 0) {
    return;
  }
  console.log(chalk2.bold.white("Recommended Remediation (External / Non-JS/TS Findings)"));
  console.log(
    chalk2.dim(
      "Automatic --fix patching is scoped to native JS/TS rules; apply the fixes below manually:"
    )
  );
  console.log();
  for (const item of items) {
    console.log(
      `  ${chalk2.yellow("\u2022")} [${chalk2.cyan(item.source)}] ${chalk2.bold(item.ruleId)} ${chalk2.white(item.ruleName)} ${chalk2.dim(`(${item.file}:${item.line})`)}`
    );
    console.log(`    ${chalk2.dim("Action:")} ${item.remediation}`);
    console.log(`    ${chalk2.dim("Docs:")}   ${chalk2.blue.underline(item.docsUrl)}`);
  }
  console.log();
}
function printPatches(patches, applied) {
  if (patches.length === 0) {
    console.log(chalk2.yellow("No automatic local patches were generated."));
    return;
  }
  console.log(
    chalk2.bold.white(
      applied ? "Applied Local Patches (Code Diff)" : "Proposed Local Patches (Code Diff)"
    )
  );
  console.log();
  for (const patch of patches) {
    console.log(
      `${chalk2.bold.cyan(patch.file)} ${chalk2.dim(`(${patch.changes.length} fix${patch.changes.length === 1 ? "" : "es"})`)}`
    );
    for (const change of patch.changes) {
      console.log(`  ${chalk2.green("\u2022")} ${chalk2.bold(change.ruleId)} L${change.line}: ${change.description}`);
    }
    console.log();
    console.log(formatColoredDiff(patch));
    console.log();
  }
}

// src/cli.ts
function createProgram() {
  const program2 = new Command();
  program2.name("ghostpatch").description("Universal local-first polyglot attack-chain orchestrator and auto-patcher CLI").version("0.1.0").option("--check-deps", "Check availability of external engines (gitleaks, trivy, semgrep)").action((options) => {
    if (options.checkDeps) {
      const statuses = detectExternalEngines();
      printDepsStatus(statuses);
      return;
    }
    program2.help();
  });
  program2.command("scan").description("Scan a codebase for multi-step attack chains across native and external engines").argument("[path]", "Path to the file or directory to scan", ".").option("-f, --fix", "Automatically apply safe local JS/TS security patches", false).action(async (targetPath, options) => {
    const resolvedPath = resolve4(process.cwd(), targetPath);
    console.log(
      `
${chalk3.bold.cyan("ghostpatch")} ${chalk3.dim("v0.1.0")} ${chalk3.dim("\u2014 universal local-first attack-chain orchestrator")}`
    );
    console.log(`${chalk3.dim("Target:")} ${chalk3.white(resolvedPath)}`);
    if (options.fix) {
      console.log(`${chalk3.dim("Mode:")}   ${chalk3.yellow("scan + safe local JS/TS auto-fix")}`);
    }
    console.log();
    if (!existsSync4(resolvedPath)) {
      console.error(chalk3.red(`Error: Path does not exist: ${resolvedPath}`));
      process.exitCode = 1;
      return;
    }
    const spinner = ora({
      text: `Scanning ${chalk3.cyan(targetPath)} with native and installed external engines...`,
      color: "cyan"
    }).start();
    try {
      const externalPromise = runExternalScanners(resolvedPath);
      const appMap = mapApp(resolvedPath);
      const externalBatch = await externalPromise;
      const enginesUsed = ["native", ...externalBatch.enginesRan];
      spinner.text = "Normalizing, deduplicating, and linking cross-engine attack chains...";
      const normalizedFindings = normalizeAllFindings(appMap, externalBatch.results);
      const report = buildChainGraph(appMap, {
        findings: normalizedFindings,
        engines: enginesUsed
      });
      spinner.succeed(
        chalk3.green(
          `Ran ${chalk3.bold(enginesUsed.join(" \xB7 "))} \u2014 linked ${chalk3.bold(String(report.totalFindings))} finding(s) into ${chalk3.bold(String(report.totalChains))} attack chain(s).`
        )
      );
      const engineErrors = externalBatch.results.filter((r) => r.error);
      for (const failed of engineErrors) {
        console.log(
          chalk3.dim(`Note: ${failed.engine} skipped (${failed.error})`)
        );
      }
      printTerminalReport(report, {
        fixMode: options.fix,
        targetArg: targetPath
      });
      if (report.chains.length === 0) {
        return;
      }
      const patches = generatePatches(report);
      const manualRemediations = collectManualRemediations(report);
      if (options.fix) {
        if (patches.length > 0) {
          const fixSpinner = ora({
            text: `Applying ${patches.length} safe local JS/TS patch(es)...`,
            color: "yellow"
          }).start();
          const applyResult = applyPatches(patches);
          fixSpinner.succeed(
            chalk3.green(
              `Applied ${chalk3.bold(String(applyResult.totalChanges))} fix(es) across ${chalk3.bold(String(applyResult.totalFilesPatched))} JS/TS file(s).`
            )
          );
          console.log();
          printPatches(patches, true);
        } else {
          console.log(
            chalk3.dim("No auto-patchable native JS/TS findings to modify.")
          );
          console.log();
        }
        printManualRemediations(manualRemediations);
      } else {
        if (patches.length > 0) {
          printPatches(patches, false);
        }
        printManualRemediations(manualRemediations);
      }
    } catch (error) {
      spinner.fail(chalk3.red("Scan failed."));
      const message = error instanceof Error ? error.message : String(error);
      console.error(chalk3.red(message));
      process.exitCode = 1;
    }
  });
  return program2;
}
var program = createProgram();
program.parseAsync(process.argv).catch((error) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(chalk3.red(`Unexpected error: ${message}`));
  process.exitCode = 1;
});
export {
  createProgram
};
