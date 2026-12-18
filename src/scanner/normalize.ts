import { isAbsolute, relative, resolve } from 'node:path';
import { buildDocsUrl, type RuleCategory, type Severity } from './rules.js';
import type { AppMap, Finding as NativeFinding, RouteEntry, RouteFramework } from './mapApp.js';
import type { ExternalEngineResult, ScannerSource } from './externalScanners.js';

export type NormalizedCategory = RuleCategory | 'cve' | 'misconfig' | 'other';

export interface NormalizedFinding {
  id: string;
  source: ScannerSource;
  ruleId: string;
  ruleName: string;
  category: NormalizedCategory;
  severity: Severity;
  file: string;
  absoluteFile: string;
  line: number;
  column: number;
  message: string;
  snippet: string;
  remediation: string;
  docsUrl: string;
  route?: {
    method: string;
    path: string;
    framework: RouteFramework;
  };
  packageName?: string;
  installedVersion?: string;
  fixedVersion?: string;
  alsoDetectedBy?: ScannerSource[];
}

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const SOURCE_PRIORITY: Record<ScannerSource, number> = {
  native: 4,
  semgrep: 3,
  gitleaks: 2,
  trivy: 1,
};

function toPosixPath(value: string): string {
  return value.replace(/\\/g, '/').replace(/^\.\//, '');
}

function normalizeFilePath(
  rawPath: string,
  rootDir: string
): { file: string; absoluteFile: string } {
  const cleaned = rawPath.trim();
  const abs = isAbsolute(cleaned) ? resolve(cleaned) : resolve(rootDir, cleaned);
  const rel = relative(rootDir, abs);
  const file = rel && !rel.startsWith('..') ? toPosixPath(rel) : toPosixPath(cleaned);
  return { file, absoluteFile: abs };
}

function normalizeSeverity(raw: unknown, fallback: Severity = 'MEDIUM'): Severity {
  const value = String(raw ?? '').trim().toUpperCase();
  if (value === 'CRITICAL') return 'CRITICAL';
  if (value === 'HIGH' || value === 'ERROR') return 'HIGH';
  if (value === 'MEDIUM' || value === 'MODERATE' || value === 'WARNING' || value === 'WARN') {
    return 'MEDIUM';
  }
  if (value === 'LOW' || value === 'INFO' || value === 'NOTE') return 'LOW';
  return fallback;
}

function trimSnippet(value: unknown, maxLength = 160): string {
  const text = String(value ?? '').replace(/\s+/g, ' ').trim();
  if (text.length <= maxLength) {
    return text;
  }
  return `${text.slice(0, maxLength - 3)}...`;
}

function findEnclosingRouteForFile(
  routes: readonly RouteEntry[] | undefined,
  file: string,
  line: number
): NormalizedFinding['route'] | undefined {
  if (!routes || routes.length === 0 || line <= 0) {
    return undefined;
  }
  const match = routes.find((r) => r.file === file && line >= r.line && line <= r.endLine);
  if (!match) {
    return undefined;
  }
  return {
    method: match.method,
    path: match.path,
    framework: match.framework,
  };
}

function makeFindingId(source: ScannerSource, ruleId: string, file: string, line: number): string {
  return `${source}:${ruleId}:${file}:${line}`;
}

/**
 * Converts GhostPatch's native scanner findings into the shared NormalizedFinding schema.
 */
export function normalizeNativeFindings(appMap: AppMap): NormalizedFinding[] {
  return appMap.findings.map((finding: NativeFinding) => ({
    id: makeFindingId('native', finding.ruleId, finding.file, finding.line),
    source: 'native',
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
    ...(finding.route ? { route: finding.route } : {}),
  }));
}

interface GitleaksEntry {
  RuleID?: string;
  Description?: string;
  StartLine?: number;
  StartColumn?: number;
  File?: string;
  Match?: string;
  Secret?: string;
}

/**
 * Normalizes Gitleaks JSON output (`gitleaks detect --report-format json`) into NormalizedFinding[].
 */
export function normalizeGitleaksOutput(
  raw: unknown,
  rootDir: string,
  routes?: readonly RouteEntry[]
): NormalizedFinding[] {
  if (!Array.isArray(raw)) {
    return [];
  }

  const findings: NormalizedFinding[] = [];
  for (const item of raw as GitleaksEntry[]) {
    if (!item || typeof item !== 'object' || !item.File) {
      continue;
    }

    const ruleId = item.RuleID?.trim() || 'gitleaks-secret';
    const { file, absoluteFile } = normalizeFilePath(item.File, rootDir);
    const line = typeof item.StartLine === 'number' && item.StartLine > 0 ? item.StartLine : 1;
    const column = typeof item.StartColumn === 'number' && item.StartColumn > 0 ? item.StartColumn : 1;
    const description = item.Description?.trim() || `Hardcoded secret matched rule "${ruleId}"`;

    // Mask raw secret value if it appears verbatim in the snippet
    let snippetSource = item.Match ?? item.Secret ?? '';
    if (item.Secret && item.Secret.length > 8) {
      const masked = `${item.Secret.slice(0, 4)}***${item.Secret.slice(-4)}`;
      snippetSource = snippetSource.split(item.Secret).join(masked);
    }

    const route = findEnclosingRouteForFile(routes, file, line);

    findings.push({
      id: makeFindingId('gitleaks', ruleId, file, line),
      source: 'gitleaks',
      ruleId,
      ruleName: `Hardcoded Secret (${ruleId})`,
      category: 'secrets',
      severity: 'CRITICAL',
      file,
      absoluteFile,
      line,
      column,
      message: `${description} detected by Gitleaks.`,
      snippet: trimSnippet(snippetSource),
      remediation:
        'Revoke and rotate the exposed credential immediately, remove it from source control, and load it from environment variables or a secret manager.',
      docsUrl: buildDocsUrl('GP-104'),
      ...(route ? { route } : {}),
    });
  }

  return findings;
}

interface TrivyVulnerability {
  VulnerabilityID?: string;
  PkgName?: string;
  InstalledVersion?: string;
  FixedVersion?: string;
  Severity?: string;
  Title?: string;
  Description?: string;
  PrimaryURL?: string;
  References?: string[];
}

interface TrivySecret {
  RuleID?: string;
  Category?: string;
  Severity?: string;
  Title?: string;
  StartLine?: number;
  Match?: string;
}

interface TrivyMisconfiguration {
  ID?: string;
  Title?: string;
  Description?: string;
  Message?: string;
  Resolution?: string;
  Severity?: string;
  PrimaryURL?: string;
  CauseMetadata?: {
    StartLine?: number;
  };
}

interface TrivyResult {
  Target?: string;
  Vulnerabilities?: TrivyVulnerability[];
  Secrets?: TrivySecret[];
  Misconfigurations?: TrivyMisconfiguration[];
}

interface TrivyReport {
  Results?: TrivyResult[];
}

/**
 * Normalizes Trivy JSON output (`trivy fs --format json`) into NormalizedFinding[].
 */
export function normalizeTrivyOutput(
  raw: unknown,
  rootDir: string,
  routes?: readonly RouteEntry[]
): NormalizedFinding[] {
  if (!raw || typeof raw !== 'object') {
    return [];
  }

  const report = raw as TrivyReport;
  if (!Array.isArray(report.Results)) {
    return [];
  }

  const findings: NormalizedFinding[] = [];

  for (const result of report.Results) {
    const target = result.Target?.trim();
    if (!target) {
      continue;
    }
    const { file, absoluteFile } = normalizeFilePath(target, rootDir);

    if (Array.isArray(result.Vulnerabilities)) {
      for (const vuln of result.Vulnerabilities) {
        const ruleId = vuln.VulnerabilityID?.trim();
        if (!ruleId) {
          continue;
        }
        const pkg = vuln.PkgName?.trim() || 'dependency';
        const installed = vuln.InstalledVersion?.trim() || 'unknown';
        const fixed = vuln.FixedVersion?.trim();
        const severity = normalizeSeverity(vuln.Severity, 'HIGH');
        const docsUrl =
          vuln.PrimaryURL?.trim() ||
          vuln.References?.[0]?.trim() ||
          `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(ruleId)}`;
        const title = vuln.Title?.trim() || `${pkg}@${installed} vulnerable to ${ruleId}`;
        const remediation = fixed
          ? `Upgrade ${pkg} from ${installed} to ${fixed} (or later) and rebuild lockfiles.`
          : `Check upstream advisory for ${ruleId} and mitigate or replace ${pkg}@${installed}.`;

        findings.push({
          id: makeFindingId('trivy', ruleId, file, 1),
          source: 'trivy',
          ruleId,
          ruleName: `${ruleId} in ${pkg}`,
          category: 'cve',
          severity,
          file,
          absoluteFile,
          line: 1,
          column: 1,
          message: `${title} (${pkg}@${installed}${fixed ? ` -> fix: ${fixed}` : ''}).`,
          snippet: trimSnippet(`${pkg}@${installed}${fixed ? ` (fixed in ${fixed})` : ''}`),
          remediation,
          docsUrl,
          packageName: pkg,
          installedVersion: installed,
          ...(fixed ? { fixedVersion: fixed } : {}),
        });
      }
    }

    if (Array.isArray(result.Secrets)) {
      for (const secret of result.Secrets) {
        const ruleId = secret.RuleID?.trim() || 'trivy-secret';
        const line = typeof secret.StartLine === 'number' && secret.StartLine > 0 ? secret.StartLine : 1;
        const route = findEnclosingRouteForFile(routes, file, line);
        findings.push({
          id: makeFindingId('trivy', ruleId, file, line),
          source: 'trivy',
          ruleId,
          ruleName: secret.Title?.trim() || `Hardcoded Secret (${ruleId})`,
          category: 'secrets',
          severity: normalizeSeverity(secret.Severity, 'CRITICAL'),
          file,
          absoluteFile,
          line,
          column: 1,
          message: `${secret.Title?.trim() || 'Exposed secret'} detected by Trivy.`,
          snippet: trimSnippet(secret.Match ?? ''),
          remediation:
            'Rotate the exposed secret immediately and move it to environment variables or a secret manager.',
          docsUrl: buildDocsUrl('GP-104'),
          ...(route ? { route } : {}),
        });
      }
    }

    if (Array.isArray(result.Misconfigurations)) {
      for (const misconfig of result.Misconfigurations) {
        const ruleId = misconfig.ID?.trim() || 'trivy-misconfig';
        const line =
          typeof misconfig.CauseMetadata?.StartLine === 'number' &&
          misconfig.CauseMetadata.StartLine > 0
            ? misconfig.CauseMetadata.StartLine
            : 1;
        findings.push({
          id: makeFindingId('trivy', ruleId, file, line),
          source: 'trivy',
          ruleId,
          ruleName: misconfig.Title?.trim() || ruleId,
          category: 'misconfig',
          severity: normalizeSeverity(misconfig.Severity, 'MEDIUM'),
          file,
          absoluteFile,
          line,
          column: 1,
          message: misconfig.Message?.trim() || misconfig.Description?.trim() || misconfig.Title?.trim() || ruleId,
          snippet: trimSnippet(misconfig.Title ?? ruleId),
          remediation:
            misconfig.Resolution?.trim() ||
            `Review and remediate infrastructure misconfiguration ${ruleId}.`,
          docsUrl: misconfig.PrimaryURL?.trim() || buildDocsUrl(ruleId),
        });
      }
    }
  }

  return findings;
}

interface SemgrepMetadata {
  cwe?: string | string[];
  owasp?: string | string[];
  category?: string;
  references?: string[];
  source?: string;
  shortlink?: string;
}

interface SemgrepResult {
  check_id?: string;
  path?: string;
  start?: { line?: number; col?: number };
  extra?: {
    message?: string;
    severity?: string;
    lines?: string;
    metadata?: SemgrepMetadata;
  };
}

interface SemgrepReport {
  results?: SemgrepResult[];
}

function classifySemgrepCategory(checkId: string, message: string, cweText: string): NormalizedCategory {
  const haystack = `${checkId} ${message} ${cweText}`.toLowerCase();

  if (/\b(?:ssrf|server[- ]side[- ]request|cwe-918|unvalidated[- ]url)\b/.test(haystack)) {
    return 'ssrf';
  }
  if (
    /\b(?:sql[- ]?i|sqli|sql[- ]injection|cwe-89|command[- ]injection|os[- ]injection|cwe-78|code[- ]injection|cwe-94|xss|cwe-79|injection)\b/.test(
      haystack
    )
  ) {
    return 'injection';
  }
  if (
    /\b(?:hardcoded[- ]?(?:secret|password|key|token|credential)|secret|api[-_]?key|cwe-798|cwe-259)\b/.test(
      haystack
    )
  ) {
    return 'secrets';
  }
  if (
    /\b(?:missing[- ]auth|unauthenticated|broken[- ]access|jwt|csrf|cors|authorization|authentication|cwe-306|cwe-287|cwe-862)\b/.test(
      haystack
    )
  ) {
    return 'auth';
  }
  return 'other';
}

function inferSemgrepDocsUrl(
  ruleId: string,
  category: NormalizedCategory,
  metadata?: SemgrepMetadata
): string {
  const metaUrl = metadata?.shortlink?.trim() || metadata?.source?.trim() || metadata?.references?.[0]?.trim();
  if (metaUrl && /^https?:\/\//i.test(metaUrl)) {
    return metaUrl;
  }
  if (category === 'auth') return buildDocsUrl('GP-101');
  if (category === 'ssrf') return buildDocsUrl('GP-102');
  if (category === 'injection') return buildDocsUrl('GP-103');
  if (category === 'secrets') return buildDocsUrl('GP-104');
  return buildDocsUrl(encodeURIComponent(ruleId));
}

function formatSemgrepRuleName(checkId: string): string {
  const shortId = checkId.split('.').pop() || checkId;
  return shortId
    .replace(/[-_]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

/**
 * Normalizes Semgrep JSON output (`semgrep --config=auto --json`) into NormalizedFinding[].
 */
export function normalizeSemgrepOutput(
  raw: unknown,
  rootDir: string,
  routes?: readonly RouteEntry[]
): NormalizedFinding[] {
  if (!raw || typeof raw !== 'object') {
    return [];
  }

  const report = raw as SemgrepReport;
  if (!Array.isArray(report.results)) {
    return [];
  }

  const findings: NormalizedFinding[] = [];

  for (const item of report.results) {
    if (!item || typeof item !== 'object' || !item.path || !item.check_id) {
      continue;
    }

    const ruleId = item.check_id.trim();
    const { file, absoluteFile } = normalizeFilePath(item.path, rootDir);
    const line = typeof item.start?.line === 'number' && item.start.line > 0 ? item.start.line : 1;
    const column = typeof item.start?.col === 'number' && item.start.col > 0 ? item.start.col : 1;
    const message = item.extra?.message?.trim() || `Semgrep rule ${ruleId} triggered.`;
    const cweMeta = item.extra?.metadata?.cwe;
    const cweText = Array.isArray(cweMeta) ? cweMeta.join(' ') : String(cweMeta ?? '');
    const category = classifySemgrepCategory(ruleId, message, cweText);

    let severity = normalizeSeverity(item.extra?.severity, 'MEDIUM');
    if (severity === 'HIGH' && (category === 'injection' || category === 'secrets')) {
      severity = 'CRITICAL';
    }

    const route = findEnclosingRouteForFile(routes, file, line);
    const docsUrl = inferSemgrepDocsUrl(ruleId, category, item.extra?.metadata);

    findings.push({
      id: makeFindingId('semgrep', ruleId, file, line),
      source: 'semgrep',
      ruleId,
      ruleName: formatSemgrepRuleName(ruleId),
      category,
      severity,
      file,
      absoluteFile,
      line,
      column,
      message,
      snippet: trimSnippet(item.extra?.lines ?? ''),
      remediation: `Review ${file}:${line} and remediate per Semgrep rule ${ruleId}.`,
      docsUrl,
      ...(route ? { route } : {}),
    });
  }

  return findings;
}

function buildDedupKey(finding: NormalizedFinding): string {
  if (
    finding.category === 'secrets' ||
    finding.category === 'injection' ||
    finding.category === 'ssrf' ||
    finding.category === 'auth'
  ) {
    return `${finding.file}::${finding.line}::${finding.category}`;
  }
  if (finding.category === 'cve') {
    return `${finding.file}::cve::${finding.ruleId.toUpperCase()}`;
  }
  return `${finding.file}::${finding.line}::${finding.category}::${finding.ruleId.toLowerCase()}`;
}

function shouldPreferCandidate(existing: NormalizedFinding, candidate: NormalizedFinding): boolean {
  // Always prefer GhostPatch's native finding when deduplicating the same JS/TS line + issue type
  // so deterministic local `--fix` patches remain linked cleanly.
  if (existing.source === 'native' && candidate.source !== 'native') {
    return false;
  }
  if (candidate.source === 'native' && existing.source !== 'native') {
    return true;
  }

  const sevDiff = SEVERITY_RANK[candidate.severity] - SEVERITY_RANK[existing.severity];
  if (sevDiff !== 0) {
    return sevDiff > 0;
  }

  return SOURCE_PRIORITY[candidate.source] > SOURCE_PRIORITY[existing.source];
}

/**
 * Deduplicates overlapping findings on the same file + line + issue/secret type across engines,
 * preserving corroborating engine provenance in `alsoDetectedBy`.
 */
export function deduplicateFindings(findings: NormalizedFinding[]): NormalizedFinding[] {
  const byKey = new Map<string, NormalizedFinding>();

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

    // Preserve higher severity between overlapping detections
    if (SEVERITY_RANK[loser.severity] > SEVERITY_RANK[winner.severity]) {
      winner.severity = loser.severity;
    }
    if (!winner.route && loser.route) {
      winner.route = loser.route;
    }
    if (!winner.snippet && loser.snippet) {
      winner.snippet = loser.snippet;
    }

    const also = new Set<ScannerSource>([
      ...(existing.alsoDetectedBy ?? []),
      ...(finding.alsoDetectedBy ?? []),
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
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line
  );
}

/**
 * Normalizes and deduplicates findings across GhostPatch's native scanner and external tools.
 */
export function normalizeAllFindings(
  appMap: AppMap,
  externalResults: readonly ExternalEngineResult[]
): NormalizedFinding[] {
  const combined: NormalizedFinding[] = [...normalizeNativeFindings(appMap)];

  for (const result of externalResults) {
    if (!result.ran || result.rawOutput === null || result.rawOutput === undefined) {
      continue;
    }

    if (result.engine === 'gitleaks') {
      combined.push(...normalizeGitleaksOutput(result.rawOutput, appMap.rootDir, appMap.routes));
    } else if (result.engine === 'trivy') {
      combined.push(...normalizeTrivyOutput(result.rawOutput, appMap.rootDir, appMap.routes));
    } else if (result.engine === 'semgrep') {
      combined.push(...normalizeSemgrepOutput(result.rawOutput, appMap.rootDir, appMap.routes));
    }
  }

  return deduplicateFindings(combined);
}
