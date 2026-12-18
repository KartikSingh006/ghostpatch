import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { extname } from 'node:path';
import chalk from 'chalk';
import type { ChainGraphReport } from '../analyzer/chainGraph.js';
import type { NormalizedFinding } from '../scanner/normalize.js';
import type { ScannerSource } from '../scanner/externalScanners.js';

const PATCHABLE_EXTENSIONS = new Set(['.ts', '.js', '.tsx', '.jsx']);
const PATCHABLE_NATIVE_RULES = new Set(['GP-101', 'GP-102', 'GP-103', 'GP-104']);

export interface PatchChange {
  ruleId: string;
  line: number;
  description: string;
}

export interface FilePatch {
  file: string;
  absoluteFile: string;
  originalContent: string;
  patchedContent: string;
  unifiedDiff: string;
  changes: PatchChange[];
}

export interface PatchApplyResult {
  appliedFiles: string[];
  totalFilesPatched: number;
  totalChanges: number;
}

export interface ManualRemediation {
  source: ScannerSource;
  ruleId: string;
  ruleName: string;
  file: string;
  line: number;
  remediation: string;
  docsUrl: string;
}

function isAutoPatchableFinding(finding: NormalizedFinding): boolean {
  if (finding.source !== 'native') {
    return false;
  }
  if (!PATCHABLE_NATIVE_RULES.has(finding.ruleId)) {
    return false;
  }
  const ext = extname(finding.absoluteFile).toLowerCase();
  return PATCHABLE_EXTENSIONS.has(ext) && existsSync(finding.absoluteFile);
}

function toEnvVarName(identifier: string): string {
  return identifier
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9_]/g, '_')
    .toUpperCase();
}

function isTypeScriptFile(filePath: string): boolean {
  const ext = extname(filePath).toLowerCase();
  return ext === '.ts' || ext === '.tsx';
}

function splitTopLevelPlus(expr: string): string[] {
  const parts: string[] = [];
  let current = '';
  let quote: string | null = null;
  let depthParen = 0;
  let depthBracket = 0;
  let depthBrace = 0;

  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i];
    if (quote !== null) {
      current += ch;
      if (ch === '\\' && i + 1 < expr.length) {
        current += expr[i + 1];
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
      current += ch;
      continue;
    }

    if (ch === '(') depthParen += 1;
    else if (ch === ')') depthParen -= 1;
    else if (ch === '[') depthBracket += 1;
    else if (ch === ']') depthBracket -= 1;
    else if (ch === '{') depthBrace += 1;
    else if (ch === '}') depthBrace -= 1;

    if (ch === '+' && depthParen === 0 && depthBracket === 0 && depthBrace === 0) {
      parts.push(current.trim());
      current = '';
      continue;
    }

    current += ch;
  }

  if (current.trim().length > 0) {
    parts.push(current.trim());
  }
  return parts;
}

function unquoteJsString(token: string): string | null {
  if (
    (token.startsWith('"') && token.endsWith('"')) ||
    (token.startsWith("'") && token.endsWith("'"))
  ) {
    return token.slice(1, -1);
  }
  return null;
}

function escapeSingleQuoted(text: string): string {
  return text.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function parameterizeTemplateSql(templateBody: string): { sql: string; params: string[] } | null {
  const params: string[] = [];
  let paramIndex = 0;

  // Replace optional surrounding SQL single-quotes around ${expr} as well as bare ${expr}
  const sql = templateBody.replace(/'?\$\{([^}]+)\}'?/g, (_match, expr: string) => {
    paramIndex += 1;
    params.push(expr.trim());
    return `$${paramIndex}`;
  });

  if (params.length === 0) {
    return null;
  }
  return { sql, params };
}

function parameterizeConcatSql(concatExpr: string): { sql: string; params: string[] } | null {
  const parts = splitTopLevelPlus(concatExpr);
  if (parts.length < 2) {
    return null;
  }

  let sql = '';
  const params: string[] = [];

  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    const literal = unquoteJsString(part);
    if (literal !== null) {
      sql += literal;
    } else {
      // If the preceding SQL literal ended with an opening SQL single quote
      // and the next literal starts with a closing SQL single quote, strip them around $N.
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

function patchHardcodedSecretLine(line: string): { patched: string; description: string } | null {
  // Assignment or object property with secret literal: const API_KEY = 'sk-...'
  const assignMatch = line.match(
    /^(\s*(?:export\s+)?(?:const|let|var)?\s*(?:[\w$.]+\.)?([A-Za-z0-9_]+)\s*[:=]\s*)(['"`])([^'"`\r\n]+)\3(.*)$/
  );
  if (assignMatch) {
    const [, prefix, varName, , , suffix] = assignMatch;
    const envVar = toEnvVarName(varName);
    return {
      patched: `${prefix}process.env.${envVar} ?? ''${suffix}`,
      description: `Replaced hardcoded secret in ${varName} with process.env.${envVar}`,
    };
  }

  // Fallback: replace a known provider token literal inline
  const tokenMatch = line.match(
    /(['"`])((?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|(?:sk|rk)_live_[0-9a-zA-Z]{24,}|xox[baprs]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_-]{35}))\1/
  );
  if (tokenMatch) {
    return {
      patched: line.replace(tokenMatch[0], "process.env.GHOSTPATCH_SECRET ?? ''"),
      description: 'Replaced hardcoded provider secret with process.env.GHOSTPATCH_SECRET',
    };
  }

  return null;
}

function patchRawSqlLines(
  lines: string[],
  lineIndex: number
): { description: string } | null {
  const line = lines[lineIndex];

  // 1. Prisma unsafe raw helpers
  if (/\.\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/.test(line)) {
    lines[lineIndex] = line
      .replace(/\.\$queryRawUnsafe\s*\(/g, '.$queryRaw(')
      .replace(/\.\$executeRawUnsafe\s*\(/g, '.$executeRaw(');
    return { description: 'Switched unsafe raw Prisma call to parameterized raw helper' };
  }

  // 2. Inline template literal inside .query(`SELECT ... ${id}`)
  const inlineTemplateMatch = line.match(
    /(\.(?:query|execute|exec|all|get|run)\s*\(\s*)`([^`]*\$\{[^`]*)`(\s*\))/
  );
  if (inlineTemplateMatch) {
    const [, before, templateBody, after] = inlineTemplateMatch;
    const result = parameterizeTemplateSql(templateBody);
    if (result) {
      const replacement = `${before}'${escapeSingleQuoted(result.sql)}', [${result.params.join(', ')}]${after}`;
      lines[lineIndex] = line.replace(inlineTemplateMatch[0], replacement);
      return { description: 'Converted interpolated SQL query to parameterized placeholders' };
    }
  }

  // 3. Inline string concatenation inside .query("SELECT ... " + id)
  const inlineConcatMatch = line.match(
    /(\.(?:query|execute|exec|all|get|run)\s*\(\s*)([^)]+\+[^)]+)(\s*\))/
  );
  if (inlineConcatMatch) {
    const [, before, concatExpr, after] = inlineConcatMatch;
    const result = parameterizeConcatSql(concatExpr);
    if (result) {
      const replacement = `${before}'${escapeSingleQuoted(result.sql)}', [${result.params.join(', ')}]${after}`;
      lines[lineIndex] = line.replace(inlineConcatMatch[0], replacement);
      return { description: 'Converted concatenated SQL query to parameterized placeholders' };
    }
  }

  // 4. Standalone SQL variable assignment: const query = "SELECT ... '" + x + "'";
  const varAssignMatch = line.match(/^(\s*(?:const|let|var)\s+(\w+)\s*=\s*)(.+?)(;?\s*)$/);
  if (varAssignMatch) {
    const [, prefix, varName, rhs, trailing] = varAssignMatch;
    const trimmedRhs = rhs.trim();
    let result: { sql: string; params: string[] } | null = null;

    if (trimmedRhs.startsWith('`') && trimmedRhs.endsWith('`')) {
      result = parameterizeTemplateSql(trimmedRhs.slice(1, -1));
    } else if (trimmedRhs.includes('+')) {
      result = parameterizeConcatSql(trimmedRhs);
    }

    if (result) {
      const paramsVar = `${varName}Params`;
      const semi = trailing.trim().startsWith(';') ? ';' : ';';
      lines[lineIndex] = `${prefix}'${escapeSingleQuoted(result.sql)}'${semi} const ${paramsVar} = [${result.params.join(', ')}];`;

      // Update a nearby `.query(varName)` call to pass `paramsVar`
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
        description: `Converted ${varName} SQL string to parameterized query with ${paramsVar}`,
      };
    }
  }

  return null;
}

interface TextSpan {
  start: number;
  end: number;
  text: string;
}

/**
 * Finds the exact balanced span of the first top-level argument inside a call `fn(...)`
 * starting at `openParenIndex`, safely handling nested calls like `fetch(apiUrl(a, b))`
 * and `fetch(new Request(request))`.
 */
function extractCallFirstArgSpan(line: string, openParenIndex: number): TextSpan | null {
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let quote: string | null = null;
  let argEnd = -1;

  for (let i = openParenIndex + 1; i < line.length; i += 1) {
    const ch = line[i];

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

    if (ch === '(') {
      depthParen += 1;
    } else if (ch === ')') {
      if (depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
        argEnd = i;
        break;
      }
      depthParen -= 1;
    } else if (ch === '{') {
      depthBrace += 1;
    } else if (ch === '}') {
      depthBrace -= 1;
    } else if (ch === '[') {
      depthBracket += 1;
    } else if (ch === ']') {
      depthBracket -= 1;
    } else if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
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

/**
 * Finds the exact balanced span of a property value (e.g. `url: buildUrl(a, b)` inside `{ ... }`).
 */
function extractObjectPropValueSpan(line: string, valueStart: number): TextSpan | null {
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let quote: string | null = null;
  let valEnd = -1;

  for (let i = valueStart; i < line.length; i += 1) {
    const ch = line[i];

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
    else if (ch === '}') {
      if (depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
        valEnd = i;
        break;
      }
      depthBrace -= 1;
    } else if (ch === '[') depthBracket += 1;
    else if (ch === ']') depthBracket -= 1;
    else if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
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

function isStaticOrSafeTarget(target: string): boolean {
  const trimmed = target.trim();
  return (
    /^['"][^'"]*['"]$/.test(trimmed) ||
    /^`[^`$]*`$/.test(trimmed) ||
    /^(?:assertSafe[A-Za-z0-9_]*|isSafeUrl|validateUrl)\s*\(/.test(trimmed)
  );
}

function patchSsrfLine(line: string): { patched: string; description: string } | null {
  if (/\bassertSafe[A-Za-z0-9_]*\s*\(/.test(line)) {
    return null;
  }

  // 1. fetch(dynamicTarget, ...)
  const fetchMatch = /\bfetch\s*\(/.exec(line);
  if (fetchMatch) {
    const openParen = fetchMatch.index + fetchMatch[0].length - 1;
    const span = extractCallFirstArgSpan(line, openParen);
    if (span && !isStaticOrSafeTarget(span.text)) {
      const patched = `${line.slice(0, span.start)}assertSafeUrl(${span.text})${line.slice(span.end)}`;
      return {
        patched,
        description: `Wrapped fetch() target "${span.text}" with assertSafeUrl() allowlist validation`,
      };
    }
  }

  // 2. axios({ url: dynamicTarget })
  if (/\baxios\b/.test(line)) {
    const urlPropMatch = /\burl\s*:\s*/.exec(line);
    if (urlPropMatch) {
      const span = extractObjectPropValueSpan(line, urlPropMatch.index + urlPropMatch[0].length);
      if (span && !isStaticOrSafeTarget(span.text)) {
        const patched = `${line.slice(0, span.start)}assertSafeUrl(${span.text})${line.slice(span.end)}`;
        return {
          patched,
          description: `Wrapped axios url "${span.text}" with assertSafeUrl() allowlist validation`,
        };
      }
    }
  }

  // 3. axios.get(dynamicTarget, ...) / axios(dynamicTarget)
  const axiosCallMatch =
    /\baxios(?:\.(?:get|post|put|patch|delete|head|options|request))?\s*\(/.exec(line);
  if (axiosCallMatch) {
    const openParen = axiosCallMatch.index + axiosCallMatch[0].length - 1;
    const span = extractCallFirstArgSpan(line, openParen);
    if (span && !span.text.startsWith('{') && !isStaticOrSafeTarget(span.text)) {
      const patched = `${line.slice(0, span.start)}assertSafeUrl(${span.text})${line.slice(span.end)}`;
      return {
        patched,
        description: `Wrapped axios target "${span.text}" with assertSafeUrl() allowlist validation`,
      };
    }
  }

  return null;
}

function insertAuthGuard(
  lines: string[],
  finding: NormalizedFinding,
  isTs: boolean
): { description: string } | null {
  const startIndex = Math.max(0, finding.line - 1);
  let braceLineIndex = -1;

  for (let i = startIndex; i < Math.min(lines.length, startIndex + 5); i += 1) {
    if (lines[i].includes('{')) {
      braceLineIndex = i;
      break;
    }
  }

  if (braceLineIndex === -1) {
    return null;
  }

  const headerLine = lines[braceLineIndex];
  const baseIndent = headerLine.match(/^(\s*)/)?.[1] ?? '';
  const bodyIndent = `${baseIndent}  `;
  const framework = finding.route?.framework ?? 'express';

  if (framework === 'nextjs-app') {
    let reqParam = 'request';
    const emptySigMatch = headerLine.match(
      /(export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*)\(\s*\)/
    );
    if (emptySigMatch) {
      const typedParam = isTs ? 'request: Request' : 'request';
      lines[braceLineIndex] = headerLine.replace(emptySigMatch[0], `${emptySigMatch[1]}(${typedParam})`);
    } else {
      const paramMatch = headerLine.match(/\(\s*(\w+)/);
      if (paramMatch) {
        reqParam = paramMatch[1];
      }
    }

    const guardLine = `${bodyIndent}if (!${reqParam}.headers.get('authorization')) { return Response.json({ error: 'Unauthorized' }, { status: 401 }); }`;
    lines.splice(braceLineIndex + 1, 0, guardLine);
    return {
      description: `Added authorization header check to ${finding.route?.method ?? 'route'} ${finding.route?.path ?? ''}`.trim(),
    };
  }

  // Express or Next.js Pages API
  let reqParam = 'req';
  let resParam = 'res';
  const paramMatch = headerLine.match(/\(\s*([A-Za-z_$][\w$]*)\s*(?::[^,)]+)?,\s*([A-Za-z_$][\w$]*)/);
  if (paramMatch) {
    reqParam = paramMatch[1];
    resParam = paramMatch[2];
    if (reqParam === '_req') {
      lines[braceLineIndex] = headerLine.replace(/\b_req\b/, 'req');
      reqParam = 'req';
    }
  }

  const guardLine = `${bodyIndent}if (!${reqParam}.headers.authorization) { return ${resParam}.status(401).json({ error: 'Unauthorized' }); }`;
  lines.splice(braceLineIndex + 1, 0, guardLine);
  return {
    description: `Added authorization header guard to ${finding.route?.method ?? 'route'} ${finding.route?.path ?? ''}`.trim(),
  };
}

function injectSafeUrlHelper(lines: string[], isTs: boolean): void {
  const joined = lines.join('\n');
  if (/\bfunction\s+assertSafeUrl\b/.test(joined)) {
    return;
  }

  let insertIndex = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith('import ') || trimmed.startsWith('const ') && trimmed.includes('require(')) {
      insertIndex = i + 1;
    } else if (trimmed.length > 0 && !trimmed.startsWith('//') && !trimmed.startsWith('/*')) {
      break;
    }
  }

  const helperLines = isTs
    ? [
        '',
        '// TODO: Configure trusted outbound hostnames via process.env.ALLOWED_HOSTS (comma-separated)',
        "const ALLOWED_HOSTS = new Set<string>((process.env.ALLOWED_HOSTS ?? '').split(',').map((h) => h.trim()).filter(Boolean));",
        'function assertSafeUrl<T extends string | URL | Request>(input: T): T {',
        '  const rawUrl = input instanceof Request ? input.url : input instanceof URL ? input.toString() : input;',
        '  try {',
        '    const parsed = new URL(rawUrl);',
        "    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {",
        '      throw new Error(`Blocked unsupported outbound protocol: ${parsed.protocol}`);',
        '    }',
        '    if (ALLOWED_HOSTS.size > 0 && !ALLOWED_HOSTS.has(parsed.hostname)) {',
        '      throw new Error(`Blocked outbound request to disallowed host: ${parsed.hostname}`);',
        '    }',
        '  } catch (err) {',
        "    if (err instanceof Error && err.message.startsWith('Blocked ')) {",
        '      throw err;',
        '    }',
        '    // Relative or non-standard URL — review manually if derived from user input',
        '  }',
        '  return input;',
        '}',
      ]
    : [
        '',
        '// TODO: Configure trusted outbound hostnames via process.env.ALLOWED_HOSTS (comma-separated)',
        "const ALLOWED_HOSTS = new Set((process.env.ALLOWED_HOSTS ?? '').split(',').map((h) => h.trim()).filter(Boolean));",
        'function assertSafeUrl(input) {',
        '  const rawUrl = typeof Request !== \'undefined\' && input instanceof Request ? input.url : input instanceof URL ? input.toString() : input;',
        '  try {',
        '    const parsed = new URL(rawUrl);',
        "    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {",
        '      throw new Error(`Blocked unsupported outbound protocol: ${parsed.protocol}`);',
        '    }',
        '    if (ALLOWED_HOSTS.size > 0 && !ALLOWED_HOSTS.has(parsed.hostname)) {',
        '      throw new Error(`Blocked outbound request to disallowed host: ${parsed.hostname}`);',
        '    }',
        '  } catch (err) {',
        "    if (err instanceof Error && err.message.startsWith('Blocked ')) {",
        '      throw err;',
        '    }',
        '    // Relative or non-standard URL — review manually if derived from user input',
        '  }',
        '  return input;',
        '}',
      ];

  lines.splice(insertIndex, 0, ...helperLines);
}

interface DiffOp {
  type: 'equal' | 'delete' | 'insert';
  line: string;
  oldLine: number;
  newLine: number;
}

function computeLineDiffOps(oldLines: string[], newLines: string[]): DiffOp[] {
  const m = oldLines.length;
  const n = newLines.length;

  // Compute LCS table
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (oldLines[i] === newLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const ops: DiffOp[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (oldLines[i] === newLines[j]) {
      ops.push({ type: 'equal', line: oldLines[i], oldLine: i + 1, newLine: j + 1 });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: 'delete', line: oldLines[i], oldLine: i + 1, newLine: j + 1 });
      i += 1;
    } else {
      ops.push({ type: 'insert', line: newLines[j], oldLine: i + 1, newLine: j + 1 });
      j += 1;
    }
  }
  while (i < m) {
    ops.push({ type: 'delete', line: oldLines[i], oldLine: i + 1, newLine: j + 1 });
    i += 1;
  }
  while (j < n) {
    ops.push({ type: 'insert', line: newLines[j], oldLine: i + 1, newLine: j + 1 });
    j += 1;
  }

  return ops;
}

/**
 * Generates a standard unified diff between original and patched file contents.
 */
export function formatUnifiedDiff(
  filePath: string,
  original: string,
  patched: string,
  contextLines = 2
): string {
  if (original === patched) {
    return '';
  }

  const oldLines = original.split(/\r?\n/);
  const newLines = patched.split(/\r?\n/);
  const ops = computeLineDiffOps(oldLines, newLines);

  const changeIndices: number[] = [];
  for (let idx = 0; idx < ops.length; idx += 1) {
    if (ops[idx].type !== 'equal') {
      changeIndices.push(idx);
    }
  }

  if (changeIndices.length === 0) {
    return '';
  }

  // Group change indices into hunks with surrounding context
  const hunks: Array<{ start: number; end: number }> = [];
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

  const normalizedPath = filePath.replace(/\\/g, '/');
  const output: string[] = [`--- a/${normalizedPath}`, `+++ b/${normalizedPath}`];

  for (const hunk of hunks) {
    const slice = ops.slice(hunk.start, hunk.end + 1);
    const oldStart = slice[0].oldLine;
    const newStart = slice[0].newLine;
    const oldCount = slice.filter((op) => op.type !== 'insert').length;
    const newCount = slice.filter((op) => op.type !== 'delete').length;

    output.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (const op of slice) {
      if (op.type === 'equal') {
        output.push(` ${op.line}`);
      } else if (op.type === 'delete') {
        output.push(`-${op.line}`);
      } else {
        output.push(`+${op.line}`);
      }
    }
  }

  return output.join('\n');
}

export function formatColoredDiff(patch: FilePatch): string {
  const lines = patch.unifiedDiff.split('\n');
  return lines
    .map((line) => {
      if (line.startsWith('--- ') || line.startsWith('+++ ')) {
        return chalk.bold.white(line);
      }
      if (line.startsWith('@@ ')) {
        return chalk.cyan(line);
      }
      if (line.startsWith('+')) {
        return chalk.green(line);
      }
      if (line.startsWith('-')) {
        return chalk.red(line);
      }
      return chalk.dim(line);
    })
    .join('\n');
}

/**
 * Generates deterministic, 100% local code patches strictly scoped to GhostPatch's native
 * rules on JS/TS files (.ts, .js, .tsx, .jsx). External-engine and non-JS/TS findings are
 * left untouched and surfaced via `collectManualRemediations()`.
 */
export function generatePatches(report: ChainGraphReport): FilePatch[] {
  const findingsByFile = new Map<
    string,
    { file: string; absoluteFile: string; findings: NormalizedFinding[] }
  >();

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
          findings: [finding],
        });
      }
    }
  }

  const patches: FilePatch[] = [];

  for (const { file, absoluteFile, findings } of findingsByFile.values()) {
    const originalContent = readFileSync(absoluteFile, 'utf8');
    const eol = originalContent.includes('\r\n') ? '\r\n' : '\n';
    const lines = originalContent.split(/\r?\n/);
    const isTs = isTypeScriptFile(absoluteFile);
    const changes: PatchChange[] = [];
    let needsSafeUrlHelper = false;

    // Phase 1: In-place single-line transforms (do not shift line indices)
    for (const finding of findings) {
      const idx = finding.line - 1;
      if (idx < 0 || idx >= lines.length) {
        continue;
      }

      if (finding.ruleId === 'GP-104') {
        const result = patchHardcodedSecretLine(lines[idx]);
        if (result) {
          lines[idx] = result.patched;
          changes.push({ ruleId: finding.ruleId, line: finding.line, description: result.description });
        }
      } else if (finding.ruleId === 'GP-103') {
        const result = patchRawSqlLines(lines, idx);
        if (result) {
          changes.push({ ruleId: finding.ruleId, line: finding.line, description: result.description });
        }
      } else if (finding.ruleId === 'GP-102') {
        const result = patchSsrfLine(lines[idx]);
        if (result) {
          lines[idx] = result.patched;
          needsSafeUrlHelper = true;
          changes.push({ ruleId: finding.ruleId, line: finding.line, description: result.description });
        }
      }
    }

    // Phase 2: Line insertions in descending line order (prevents line-index drift)
    const authFindings = findings
      .filter((f) => f.ruleId === 'GP-101')
      .sort((a, b) => b.line - a.line);

    for (const finding of authFindings) {
      const result = insertAuthGuard(lines, finding, isTs);
      if (result) {
        changes.push({ ruleId: finding.ruleId, line: finding.line, description: result.description });
      }
    }

    // Phase 3: Inject local SSRF allowlist helper once at top of file if needed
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
        changes,
      });
    }
  }

  return patches;
}

/**
 * Writes generated local patches to disk.
 */
export function applyPatches(patches: FilePatch[]): PatchApplyResult {
  const appliedFiles: string[] = [];
  let totalChanges = 0;

  for (const patch of patches) {
    writeFileSync(patch.absoluteFile, patch.patchedContent, 'utf8');
    appliedFiles.push(patch.file);
    totalChanges += patch.changes.length;
  }

  return {
    appliedFiles,
    totalFilesPatched: appliedFiles.length,
    totalChanges,
  };
}

export function collectManualRemediations(report: ChainGraphReport): ManualRemediation[] {
  const items: ManualRemediation[] = [];
  const seen = new Set<string>();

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
        docsUrl: finding.docsUrl,
      });
    }
  }

  return items;
}

export function printManualRemediations(items: readonly ManualRemediation[]): void {
  if (items.length === 0) {
    return;
  }

  console.log(chalk.bold.white('Recommended Remediation (External / Non-JS/TS Findings)'));
  console.log(
    chalk.dim(
      'Automatic --fix patching is scoped to native JS/TS rules; apply the fixes below manually:'
    )
  );
  console.log();

  for (const item of items) {
    console.log(
      `  ${chalk.yellow('•')} [${chalk.cyan(item.source)}] ${chalk.bold(item.ruleId)} ${chalk.white(item.ruleName)} ${chalk.dim(`(${item.file}:${item.line})`)}`
    );
    console.log(`    ${chalk.dim('Action:')} ${item.remediation}`);
    console.log(`    ${chalk.dim('Docs:')}   ${chalk.blue.underline(item.docsUrl)}`);
  }
  console.log();
}

export function printPatches(patches: FilePatch[], applied: boolean): void {
  if (patches.length === 0) {
    console.log(chalk.yellow('No automatic local patches were generated.'));
    return;
  }

  console.log(
    chalk.bold.white(
      applied ? 'Applied Local Patches (Code Diff)' : 'Proposed Local Patches (Code Diff)'
    )
  );
  console.log();

  for (const patch of patches) {
    console.log(
      `${chalk.bold.cyan(patch.file)} ${chalk.dim(`(${patch.changes.length} fix${patch.changes.length === 1 ? '' : 'es'})`)}`
    );
    for (const change of patch.changes) {
      console.log(`  ${chalk.green('•')} ${chalk.bold(change.ruleId)} L${change.line}: ${change.description}`);
    }
    console.log();
    console.log(formatColoredDiff(patch));
    console.log();
  }
}
