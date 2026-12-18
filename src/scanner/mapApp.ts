import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, extname, join, relative, resolve } from 'node:path';
import {
  AUTH_SIGNAL_PATTERNS,
  PUBLIC_ROUTE_PATTERNS,
  SECRET_PLACEHOLDER_PATTERNS,
  SSRF_ALLOWLIST_PATTERNS,
  getRuleById,
  type RuleCategory,
  type Severity,
} from './rules.js';

export const SUPPORTED_EXTENSIONS = new Set(['.ts', '.js', '.tsx', '.jsx']);
export const DEFAULT_IGNORED_DIRS = new Set([
  'node_modules',
  'dist',
  'dev-dist',
  'build',
  '.next',
  'out',
  'coverage',
  '.git',
  '.dart_tool',
  'flutter_build',
  '.flutter-plugins',
]);

export const IGNORED_FILE_PATTERNS: readonly RegExp[] = [
  /\.d\.ts$/i,
  /\.min\.[jt]sx?$/i,
  /^workbox-.*\.[jt]sx?$/i,
];

const SERVER_IMPORT_PATTERN =
  /(?:\bfrom\s+['"]|\brequire\s*\(\s*['"])(?:express|fastify|koa|hono|@hapi\/hapi|next\/server|node:http|http|node:https|https|node:http2|http2|node:net|net)['"]/;

const SERVER_PATH_PATTERN =
  /(?:^|\/)(?:server\.[jt]s|(?:server|api|routes|controllers|middleware|backend|handlers)\/|pages\/api\/|app(?:\/.*)?\/route\.[jt]s$)/i;

const FRONTEND_PATH_PATTERN =
  /(?:^|\/)(?:src\/)?(?:context|contexts|components|hooks|services|views|screens|store|stores|client|browser|ui|pages\/(?!api\/))/i;

const STATIC_ASSET_ROUTE_PATTERN =
  /\.(?:ico|png|jpe?g|svg|gif|webp|css|js|map|txt|xml|json|woff2?|ttf|eot)$/i;

const SAFE_URL_CALL_PATTERN = /^(?:assertSafe[A-Za-z0-9_]*|isSafeUrl|validateUrl|sanitizeUrl)\s*\(/;

export type RouteFramework = 'express' | 'nextjs-app' | 'nextjs-pages';

export interface RouteEntry {
  framework: RouteFramework;
  method: string;
  path: string;
  file: string;
  absoluteFile: string;
  line: number;
  endLine: number;
  hasAuthCheck: boolean;
  authSignals: string[];
  snippet: string;
}

export interface Finding {
  ruleId: string;
  ruleName: string;
  category: RuleCategory;
  severity: Severity;
  docsUrl: string;
  file: string;
  absoluteFile: string;
  line: number;
  column: number;
  snippet: string;
  message: string;
  remediation: string;
  route?: {
    method: string;
    path: string;
    framework: RouteFramework;
  };
}

export interface FileScanResult {
  file: string;
  absoluteFile: string;
  routes: RouteEntry[];
  findings: Finding[];
}

export interface ScanSummary {
  totalFiles: number;
  totalRoutes: number;
  unauthenticatedRoutes: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
}

export interface AppMap {
  rootDir: string;
  scannedFiles: string[];
  routes: RouteEntry[];
  findings: Finding[];
  files: FileScanResult[];
  summary: ScanSummary;
}

export interface MapAppOptions {
  ignoreDirs?: Iterable<string>;
}

function toPosixPath(filePath: string): string {
  return filePath.replace(/\\/g, '/');
}

function isIgnoredSourceFile(fileName: string): boolean {
  const base = basename(fileName);
  return IGNORED_FILE_PATTERNS.some((pattern) => pattern.test(base));
}

function trimSnippet(lineText: string, maxLength = 160): string {
  const trimmed = lineText.trim();
  if (trimmed.length <= maxLength) {
    return trimmed;
  }
  return `${trimmed.slice(0, maxLength - 3)}...`;
}

function canStartRegexLiteral(prevNonWs: string, prevWord: string): boolean {
  if (prevNonWs === '') {
    return true;
  }
  if ('=([{:;,!&|?+-*%^~<>'.includes(prevNonWs)) {
    return true;
  }
  return [
    'return',
    'case',
    'throw',
    'typeof',
    'void',
    'delete',
    'in',
    'of',
    'new',
    'else',
    'do',
  ].includes(prevWord);
}

/**
 * Strips single-line and block comments while preserving newlines, string literals,
 * and regex literals so regex offsets map to exact line/column numbers without
 * comment false positives or quote desynchronization inside regex literals.
 */
function stripCommentsPreservingLines(source: string): string {
  const out: string[] = [];
  let i = 0;
  const len = source.length;
  let quote: string | null = null;
  let prevNonWs = '';
  let prevWord = '';

  while (i < len) {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    if (quote !== null) {
      out.push(ch);
      if (ch === '\\' && i + 1 < len) {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
        prevNonWs = ch;
        prevWord = '';
      }
      i += 1;
      continue;
    }

    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      out.push(ch);
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 2;
      while (i < len && source[i] !== '\n' && source[i] !== '\r') {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      while (i < len) {
        if (source[i] === '*' && i + 1 < len && source[i + 1] === '/') {
          out.push(' ', ' ');
          i += 2;
          break;
        }
        out.push(source[i] === '\n' || source[i] === '\r' ? source[i] : ' ');
        i += 1;
      }
      continue;
    }

    // Handle regex literals so quotes inside `/['"`]/` don't confuse string tracking
    if (ch === '/' && canStartRegexLiteral(prevNonWs, prevWord)) {
      out.push(ch);
      i += 1;
      let inCharClass = false;
      while (i < len && source[i] !== '\n' && source[i] !== '\r') {
        const rch = source[i];
        out.push(rch);
        if (rch === '\\' && i + 1 < len) {
          out.push(source[i + 1]);
          i += 2;
          continue;
        }
        if (rch === '[') {
          inCharClass = true;
        } else if (rch === ']') {
          inCharClass = false;
        } else if (rch === '/' && !inCharClass) {
          i += 1;
          break;
        }
        i += 1;
      }
      prevNonWs = '/';
      prevWord = '';
      continue;
    }

    out.push(ch);
    if (!/\s/.test(ch)) {
      if (/[A-Za-z0-9_$]/.test(ch)) {
        prevWord = /[A-Za-z0-9_$]/.test(prevNonWs) ? `${prevWord}${ch}` : ch;
      } else {
        prevWord = '';
      }
      prevNonWs = ch;
    }
    i += 1;
  }

  return out.join('');
}

function getLineAndColumn(content: string, index: number): { line: number; column: number } {
  let line = 1;
  let lastNewline = -1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content[i] === '\n') {
      line += 1;
      lastNewline = i;
    }
  }
  return { line, column: index - lastNewline };
}

/**
 * Finds the end index of a delimited block (e.g. `{...}` or `(...)`) starting from `openIndex`.
 * Handles string literals and regex literals so delimiters or quotes inside them never desync matching.
 */
function findMatchingDelimiterEnd(
  code: string,
  openIndex: number,
  openChar: '(' | '{',
  closeChar: ')' | '}'
): number {
  let depth = 0;
  let quote: string | null = null;
  let prevNonWs = '';
  let prevWord = '';

  for (let i = openIndex; i < code.length; i += 1) {
    const ch = code[i];

    if (quote !== null) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
        prevNonWs = ch;
        prevWord = '';
      }
      continue;
    }

    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }

    // Skip regex literals so parentheses/braces/quotes inside `/.../` don't break matching
    if (ch === '/' && canStartRegexLiteral(prevNonWs, prevWord)) {
      i += 1;
      let inCharClass = false;
      while (i < code.length && code[i] !== '\n' && code[i] !== '\r') {
        const rch = code[i];
        if (rch === '\\') {
          i += 2;
          continue;
        }
        if (rch === '[') {
          inCharClass = true;
        } else if (rch === ']') {
          inCharClass = false;
        } else if (rch === '/' && !inCharClass) {
          break;
        }
        i += 1;
      }
      prevNonWs = '/';
      prevWord = '';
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
        prevWord = '';
      }
      prevNonWs = ch;
    }
  }

  return code.length - 1;
}

function splitTopLevelArgs(argsText: string): string[] {
  const args: string[] = [];
  let start = 0;
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let quote: string | null = null;

  for (let i = 0; i < argsText.length; i += 1) {
    const ch = argsText[i];

    if (quote !== null) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }

    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }

    if (ch === '(') depthParen += 1;
    else if (ch === ')') depthParen -= 1;
    else if (ch === '{') depthBrace += 1;
    else if (ch === '}') depthBrace -= 1;
    else if (ch === '[') depthBracket += 1;
    else if (ch === ']') depthBracket -= 1;
    else if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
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

function findAuthSignals(text: string): string[] {
  const signals = new Set<string>();
  for (const pattern of AUTH_SIGNAL_PATTERNS) {
    const match = text.match(pattern);
    if (match) {
      signals.add(match[0]);
    }
  }
  return [...signals];
}

function isPublicRoute(method: string, routePath: string): boolean {
  const normalized = routePath.trim();
  if (PUBLIC_ROUTE_PATTERNS.some((pattern) => pattern.test(normalized))) {
    return true;
  }
  if (method.toUpperCase() === 'GET' && STATIC_ASSET_ROUTE_PATTERN.test(normalized)) {
    return true;
  }
  return false;
}

function matchesRoutePrefix(routePath: string, prefix: string): boolean {
  const cleanPrefix = prefix.replace(/\/+$/, '') || '/';
  if (cleanPrefix === '/') {
    return true;
  }
  return routePath === cleanPrefix || routePath.startsWith(`${cleanPrefix}/`);
}

function inferNextAppRoutePath(relativeFile: string): string {
  const normalized = toPosixPath(relativeFile);
  const match = normalized.match(/(?:^|\/)app(\/.*)?\/route\.[jt]sx?$/i);
  if (!match) {
    return `/${normalized.replace(/\.[jt]sx?$/i, '')}`;
  }

  const rawSegment = match[1] ?? '';
  const cleaned = rawSegment
    .split('/')
    .filter((segment) => segment.length > 0 && !/^\(.+\)$/.test(segment))
    .join('/');

  return cleaned ? `/${cleaned}` : '/';
}

function inferNextPagesApiRoutePath(relativeFile: string): string {
  const normalized = toPosixPath(relativeFile);
  const match = normalized.match(/(?:^|\/)pages(\/api\/.+)\.[jt]sx?$/i);
  if (!match) {
    return `/${normalized.replace(/\.[jt]sx?$/i, '')}`;
  }

  const withoutIndex = match[1].replace(/\/index$/i, '');
  return withoutIndex || '/api';
}

/**
 * Determines whether a file is server-side (eligible for GP-102 SSRF detection)
 * rather than browser/React client code.
 */
export function isServerSideFile(
  relativeFile: string,
  strippedSource: string,
  routes: RouteEntry[]
): boolean {
  // Explicit Next.js/React client directive is never server-side
  if (/^\s*['"]use client['"]/.test(strippedSource)) {
    return false;
  }

  // Files defining Express or Next.js API routes are always server-side
  if (routes.length > 0) {
    return true;
  }

  // Files importing server/HTTP frameworks or Node HTTP modules are server-side
  if (SERVER_IMPORT_PATTERN.test(strippedSource)) {
    return true;
  }

  const normalized = toPosixPath(relativeFile);

  // Skip browser React/JSX files and frontend folders unless caught above
  const ext = extname(normalized).toLowerCase();
  if (ext === '.tsx' || ext === '.jsx') {
    return false;
  }

  if (FRONTEND_PATH_PATTERN.test(normalized)) {
    return false;
  }

  return SERVER_PATH_PATTERN.test(normalized);
}

/**
 * Recursively collects `.ts`, `.js`, `.tsx`, and `.jsx` files while ignoring
 * generated/build directories (`node_modules`, `dist`, `dev-dist`, `build`, `.next`,
 * `out`, `coverage`, `.git`) and minified/workbox/declaration files.
 */
export function collectSourceFiles(targetPath: string, options: MapAppOptions = {}): string[] {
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

  const collected: string[] = [];

  function walk(dir: string): void {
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

interface UseAuthMount {
  targetName: string;
  prefix: string | null;
  line: number;
  signals: string[];
}

function findNamedFunctionBody(stripped: string, fnName: string): string | null {
  const escaped = fnName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const fnRegex = new RegExp(
    `\\b(?:(?:async\\s+)?function\\s+${escaped}\\s*\\(|(?:const|let|var)\\s+${escaped}\\s*=\\s*(?:async\\s*)?\\()`
  );
  const match = fnRegex.exec(stripped);
  if (!match) {
    return null;
  }
  const braceIndex = stripped.indexOf('{', match.index);
  if (braceIndex === -1) {
    return null;
  }
  const endIndex = findMatchingDelimiterEnd(stripped, braceIndex, '{', '}');
  return stripped.slice(match.index, endIndex + 1);
}

function detectExpressRoutes(
  stripped: string,
  originalLines: string[],
  relativeFile: string,
  absoluteFile: string
): RouteEntry[] {
  const routes: RouteEntry[] = [];

  // Track ALL router/app-level `.use(...)` auth middleware mounts (both global and path-prefixed)
  const useMounts: UseAuthMount[] = [];
  const useRegex = /\b(app|server|[A-Za-z_$][\w$]*[Rr]outer|router)\.use\s*\(/g;
  let useMatch: RegExpExecArray | null;
  while ((useMatch = useRegex.exec(stripped)) !== null) {
    const targetName = useMatch[1];
    const openParen = stripped.indexOf('(', useMatch.index);
    const closeParen = findMatchingDelimiterEnd(stripped, openParen, '(', ')');
    const argsText = stripped.slice(openParen + 1, closeParen);
    const args = splitTopLevelArgs(argsText);

    let prefix: string | null = null;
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

  const routeRegex =
    /\b(app|server|[A-Za-z_$][\w$]*[Rr]outer|router)\.(get|post|put|patch|delete|all)\s*\(\s*(['"`])([^'"`]+)\3/gi;
  let match: RegExpExecArray | null;
  while ((match = routeRegex.exec(stripped)) !== null) {
    const targetName = match[1];
    const method = match[2].toUpperCase();
    const routePath = match[4];
    const openParen = stripped.indexOf('(', match.index);
    const closeParen = findMatchingDelimiterEnd(stripped, openParen, '(', ')');
    const routeBlock = stripped.slice(match.index, closeParen + 1);

    const startPos = getLineAndColumn(stripped, match.index);
    const endPos = getLineAndColumn(stripped, closeParen);

    const signals = findAuthSignals(routeBlock);

    // Check middleware and handler arguments across single-line and multi-line route definitions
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

    // Apply matching router/app `.use(...)` auth middleware defined before this route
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

    const firstLine = (originalLines[startPos.line - 1] ?? '').trim();
    const snippetSource =
      firstLine.includes(routePath) || startPos.line >= originalLines.length
        ? firstLine
        : `${firstLine} ${(originalLines[startPos.line] ?? '').trim()}`;

    routes.push({
      framework: 'express',
      method,
      path: routePath,
      file: relativeFile,
      absoluteFile,
      line: startPos.line,
      endLine: endPos.line,
      hasAuthCheck: signals.length > 0,
      authSignals: signals,
      snippet: trimSnippet(snippetSource),
    });
  }

  return routes;
}

function detectNextJsRoutes(
  stripped: string,
  originalLines: string[],
  relativeFile: string,
  absoluteFile: string
): RouteEntry[] {
  const routes: RouteEntry[] = [];
  const normalized = toPosixPath(relativeFile);
  const isAppRouterFile =
    /(?:^|\/)app(?:\/.*)?\/route\.[jt]sx?$/i.test(normalized) ||
    /\bfrom\s+['"]next\/server['"]/.test(stripped);
  const isPagesApiFile =
    /(?:^|\/)pages\/api\/.+\.[jt]sx?$/i.test(normalized) ||
    /\bNextApiRequest\b|\bNextApiResponse\b/.test(stripped);

  if (isAppRouterFile) {
    const appHandlerRegex =
      /\bexport\s+(?:async\s+)?(?:function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*=)/g;
    let match: RegExpExecArray | null;
    while ((match = appHandlerRegex.exec(stripped)) !== null) {
      const method = (match[1] ?? match[2]).toUpperCase();
      const startPos = getLineAndColumn(stripped, match.index);
      const braceIndex = stripped.indexOf('{', match.index);
      const endIndex =
        braceIndex !== -1
          ? findMatchingDelimiterEnd(stripped, braceIndex, '{', '}')
          : Math.min(stripped.length - 1, match.index + 200);
      const endPos = getLineAndColumn(stripped, endIndex);
      const block = stripped.slice(match.index, endIndex + 1);
      const signals = findAuthSignals(block);

      routes.push({
        framework: 'nextjs-app',
        method,
        path: inferNextAppRoutePath(relativeFile),
        file: relativeFile,
        absoluteFile,
        line: startPos.line,
        endLine: endPos.line,
        hasAuthCheck: signals.length > 0,
        authSignals: signals,
        snippet: trimSnippet(originalLines[startPos.line - 1] ?? ''),
      });
    }
  }

  if (isPagesApiFile) {
    const pagesHandlerRegex =
      /\bexport\s+default\s+(?:(?:async\s+)?function\s*\w*\s*\(|(?:async\s+)?\([^)]*\)\s*=>|(\w+)\s*\()/g;
    const match = pagesHandlerRegex.exec(stripped);
    if (match) {
      const startPos = getLineAndColumn(stripped, match.index);
      const signals = findAuthSignals(stripped);

      routes.push({
        framework: 'nextjs-pages',
        method: 'ALL',
        path: inferNextPagesApiRoutePath(relativeFile),
        file: relativeFile,
        absoluteFile,
        line: startPos.line,
        endLine: originalLines.length,
        hasAuthCheck: signals.length > 0,
        authSignals: signals,
        snippet: trimSnippet(originalLines[startPos.line - 1] ?? ''),
      });
    }
  }

  return routes;
}

function findEnclosingRoute(routes: RouteEntry[], line: number): RouteEntry | undefined {
  return routes.find((route) => line >= route.line && line <= route.endLine);
}

function createFinding(
  ruleId: string,
  file: string,
  absoluteFile: string,
  line: number,
  column: number,
  snippet: string,
  message: string,
  route?: RouteEntry
): Finding {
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
    ...(route
      ? {
          route: {
            method: route.method,
            path: route.path,
            framework: route.framework,
          },
        }
      : {}),
  };
}

function detectMissingAuthFindings(routes: RouteEntry[]): Finding[] {
  const findings: Finding[] = [];
  for (const route of routes) {
    if (route.hasAuthCheck || isPublicRoute(route.method, route.path)) {
      continue;
    }

    findings.push(
      createFinding(
        'GP-101',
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

function isStaticStringExpression(expr: string): boolean {
  const trimmed = expr.trim();
  if (/^['"][^'"]*['"]$/.test(trimmed) || /^`[^`$]*`$/.test(trimmed)) {
    return true;
  }
  // Concatenation of only static string literals (e.g. 'https://api.example.com' + '/v1')
  if (trimmed.includes('+')) {
    const parts = trimmed.split('+').map((p) => p.trim());
    return (
      parts.length > 1 &&
      parts.every((p) => /^['"][^'"]*['"]$/.test(p) || /^`[^`$]*`$/.test(p))
    );
  }
  return false;
}

function isAlreadyValidatedUrlTarget(expr: string): boolean {
  const trimmed = expr.trim();
  return isStaticStringExpression(trimmed) || SAFE_URL_CALL_PATTERN.test(trimmed);
}

function hasNearbySsrfAllowlist(
  originalLines: string[],
  line: number,
  targetExpr: string,
  enclosingRoute?: RouteEntry
): boolean {
  let contextWindow: string;
  if (enclosingRoute) {
    contextWindow = originalLines
      .slice(Math.max(0, enclosingRoute.line - 1), enclosingRoute.endLine)
      .join('\n');
  } else {
    contextWindow = originalLines.slice(Math.max(0, line - 20), line + 5).join('\n');
  }

  if (SSRF_ALLOWLIST_PATTERNS.some((pattern) => pattern.test(contextWindow))) {
    return true;
  }

  // Recognize prior variable validation: `const safe = assertSafeUrl(...)` or `assertSafeUrl(target)`
  const trimmedTarget = targetExpr.trim();
  if (/^[A-Za-z_$][\w$]*$/.test(trimmedTarget)) {
    const escaped = trimmedTarget.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const targetValidatedPattern = new RegExp(
      `(?:\\b${escaped}\\s*=\\s*assertSafe[A-Za-z0-9_]*\\s*\\(|\\bassertSafe[A-Za-z0-9_]*\\s*\\(\\s*${escaped}\\b)`
    );
    if (targetValidatedPattern.test(contextWindow)) {
      return true;
    }
  }

  return false;
}

function detectSsrfFindings(
  stripped: string,
  originalLines: string[],
  relativeFile: string,
  absoluteFile: string,
  routes: RouteEntry[]
): Finding[] {
  // SSRF only applies on the server, never in browser/React client code
  if (!isServerSideFile(relativeFile, stripped, routes)) {
    return [];
  }

  const findings: Finding[] = [];
  const seenLines = new Set<number>();

  // 1. fetch(firstArg, ...)
  const fetchRegex = /\bfetch\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = fetchRegex.exec(stripped)) !== null) {
    const openParen = stripped.indexOf('(', match.index);
    const closeParen = findMatchingDelimiterEnd(stripped, openParen, '(', ')');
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
        'GP-102',
        relativeFile,
        absoluteFile,
        line,
        column,
        trimSnippet(originalLines[line - 1] ?? ''),
        `Unvalidated fetch() call uses dynamic target "${trimSnippet(firstArg, 60)}" without allowlist validation.`,
        enclosingRoute
      )
    );
  }

  // 2. axios(...) or axios.get/post/put/patch/delete/head/options/request(...)
  const axiosRegex = /\baxios(?:\.(get|post|put|patch|delete|head|options|request))?\s*\(/g;
  while ((match = axiosRegex.exec(stripped)) !== null) {
    const methodName = match[1];
    const openParen = stripped.indexOf('(', match.index);
    const closeParen = findMatchingDelimiterEnd(stripped, openParen, '(', ')');
    const argsText = stripped.slice(openParen + 1, closeParen).trim();

    let dynamicTarget: string | null = null;
    if (argsText.startsWith('{')) {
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
    const callLabel = methodName ? `axios.${methodName}()` : 'axios()';
    findings.push(
      createFinding(
        'GP-102',
        relativeFile,
        absoluteFile,
        line,
        column,
        trimSnippet(originalLines[line - 1] ?? ''),
        `Unvalidated ${callLabel} call uses dynamic target "${trimSnippet(dynamicTarget, 60)}" without allowlist validation.`,
        enclosingRoute
      )
    );
  }

  return findings;
}

function extractFirstArgument(argsText: string): string {
  const args = splitTopLevelArgs(argsText);
  return args[0] ?? '';
}

function detectRawSqlFindings(
  stripped: string,
  originalLines: string[],
  relativeFile: string,
  absoluteFile: string,
  routes: RouteEntry[]
): Finding[] {
  const rule = getRuleById('GP-103');
  const findings: Finding[] = [];
  const seenLines = new Set<number>();

  for (const basePattern of rule.patterns) {
    const flags = basePattern.flags.includes('g') ? basePattern.flags : `${basePattern.flags}g`;
    const regex = new RegExp(basePattern.source, flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(stripped)) !== null) {
      const { line, column } = getLineAndColumn(stripped, match.index);
      if (seenLines.has(line)) {
        continue;
      }
      seenLines.add(line);

      const enclosingRoute = findEnclosingRoute(routes, line);
      findings.push(
        createFinding(
          'GP-103',
          relativeFile,
          absoluteFile,
          line,
          column,
          trimSnippet(originalLines[line - 1] ?? ''),
          'Raw SQL query uses string interpolation, concatenation, or an unsafe raw query helper.',
          enclosingRoute
        )
      );
    }
  }

  return findings;
}

function isPlaceholderSecret(value: string): boolean {
  return SECRET_PLACEHOLDER_PATTERNS.some((pattern) => pattern.test(value));
}

function detectHardcodedSecretFindings(
  stripped: string,
  originalLines: string[],
  relativeFile: string,
  absoluteFile: string,
  routes: RouteEntry[]
): Finding[] {
  const rule = getRuleById('GP-104');
  const findings: Finding[] = [];
  const seenLines = new Set<number>();

  for (let i = 0; i < rule.patterns.length; i += 1) {
    const basePattern = rule.patterns[i];
    const isGenericAssignmentPattern = i === rule.patterns.length - 1;
    const flags = basePattern.flags.includes('g') ? basePattern.flags : `${basePattern.flags}g`;
    const regex = new RegExp(basePattern.source, flags);

    let match: RegExpExecArray | null;
    while ((match = regex.exec(stripped)) !== null) {
      if (isGenericAssignmentPattern) {
        const candidateValue = match[2] ?? '';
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
          'GP-104',
          relativeFile,
          absoluteFile,
          line,
          column,
          trimSnippet(originalLines[line - 1] ?? ''),
          'Hardcoded secret or credential detected in source code.',
          enclosingRoute
        )
      );
    }
  }

  return findings;
}

function resolveRelativeImportPath(fromAbsoluteFile: string, importSpecifier: string): string | null {
  if (!importSpecifier.startsWith('.')) {
    return null;
  }

  const baseDir = dirname(fromAbsoluteFile);
  const strippedExt = importSpecifier.replace(/\.[cm]?[jt]sx?$/i, '');
  const candidates = [
    resolve(baseDir, importSpecifier),
    resolve(baseDir, `${strippedExt}.ts`),
    resolve(baseDir, `${strippedExt}.js`),
    resolve(baseDir, `${strippedExt}.tsx`),
    resolve(baseDir, `${strippedExt}.jsx`),
    resolve(baseDir, strippedExt, 'index.ts'),
    resolve(baseDir, strippedExt, 'index.js'),
  ];

  for (const candidate of candidates) {
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

/**
 * Finds router files mounted behind auth middleware across files, e.g.:
 * `import adminRouter from './routes/admin';`
 * `app.use('/api/admin', requireAuth, isAdmin, adminRouter);`
 */
function collectMountedRouterAuth(absoluteFiles: string[]): Map<string, string[]> {
  const protectedRouters = new Map<string, string[]>();

  for (const file of absoluteFiles) {
    const source = readFileSync(file, 'utf8');
    const stripped = stripCommentsPreservingLines(source);
    if (!/\.(?:use)\s*\(/.test(stripped)) {
      continue;
    }

    const imports = new Map<string, string>();
    const esmImportRegex =
      /\bimport\s+(?:([A-Za-z_$][\w$]*)|\{([^}]+)\})\s+from\s+['"]([^'"]+)['"]/g;
    let impMatch: RegExpExecArray | null;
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
        for (const part of impMatch[2].split(',')) {
          const alias = part.trim().split(/\s+as\s+/).pop()?.trim();
          if (alias) {
            imports.set(alias, resolved);
          }
        }
      }
    }

    const cjsRequireRegex =
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
    let reqMatch: RegExpExecArray | null;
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
    let useMatch: RegExpExecArray | null;
    while ((useMatch = useRegex.exec(stripped)) !== null) {
      const openParen = stripped.indexOf('(', useMatch.index);
      const closeParen = findMatchingDelimiterEnd(stripped, openParen, '(', ')');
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

export function scanFile(
  absoluteFile: string,
  rootDir: string,
  inheritedAuthSignals: string[] = []
): FileScanResult {
  const source = readFileSync(absoluteFile, 'utf8');
  const relativeFile = toPosixPath(relative(rootDir, absoluteFile) || absoluteFile);
  const originalLines = source.split(/\r?\n/);
  const stripped = stripCommentsPreservingLines(source);

  const routes: RouteEntry[] = [
    ...detectExpressRoutes(stripped, originalLines, relativeFile, absoluteFile),
    ...detectNextJsRoutes(stripped, originalLines, relativeFile, absoluteFile),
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

  const findings: Finding[] = [
    ...detectMissingAuthFindings(routes),
    ...detectSsrfFindings(stripped, originalLines, relativeFile, absoluteFile, routes),
    ...detectRawSqlFindings(stripped, originalLines, relativeFile, absoluteFile, routes),
    ...detectHardcodedSecretFindings(stripped, originalLines, relativeFile, absoluteFile, routes),
  ].sort((a, b) => a.line - b.line || a.column - b.column);

  return {
    file: relativeFile,
    absoluteFile,
    routes,
    findings,
  };
}

export function mapApp(targetPath: string, options: MapAppOptions = {}): AppMap {
  const resolvedTarget = resolve(targetPath);
  const stats = statSync(resolvedTarget);
  const rootDir = stats.isDirectory() ? resolvedTarget : resolve(resolvedTarget, '..');

  const absoluteFiles = collectSourceFiles(resolvedTarget, options);
  const mountedRouterAuth = collectMountedRouterAuth(absoluteFiles);
  const files = absoluteFiles.map((file) =>
    scanFile(file, rootDir, mountedRouterAuth.get(file) ?? [])
  );

  const routes = files.flatMap((result) => result.routes);
  const findings = files.flatMap((result) => result.findings);

  const bySeverity: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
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
      bySeverity,
    },
  };
}
