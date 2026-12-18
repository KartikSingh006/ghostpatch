import type { AppMap, RouteFramework } from '../scanner/mapApp.js';
import type { Severity } from '../scanner/rules.js';
import type { ScannerSource } from '../scanner/externalScanners.js';
import {
  normalizeNativeFindings,
  type NormalizedCategory,
  type NormalizedFinding,
} from '../scanner/normalize.js';

export type AttackStage = 'entry' | 'exploit' | 'impact';
export type ChainScope = 'route' | 'file' | 'service';

export interface ChainNode {
  id: string;
  stage: AttackStage;
  finding: NormalizedFinding;
}

export interface ChainEdge {
  from: string;
  to: string;
  label: string;
}

export interface AttackChain {
  id: string;
  scope: ChainScope;
  title: string;
  severity: Severity;
  escalated: boolean;
  file: string;
  absoluteFile: string;
  files: string[];
  engines: ScannerSource[];
  route?: {
    method: string;
    path: string;
    framework: RouteFramework;
  };
  ruleIds: string[];
  primaryRuleId: string;
  primaryDocsUrl: string;
  docsUrls: string[];
  nodes: ChainNode[];
  edges: ChainEdge[];
  findings: NormalizedFinding[];
  attackPath: string;
}

export interface ChainGraphReport {
  rootDir: string;
  engines: ScannerSource[];
  totalFiles: number;
  totalRoutes: number;
  totalFindings: number;
  totalChains: number;
  multiStepChains: number;
  chains: AttackChain[];
  bySeverity: Record<Severity, number>;
}

export interface ChainGraphOptions {
  findings?: NormalizedFinding[];
  engines?: ScannerSource[];
}

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

const STAGE_ORDER: Record<AttackStage, number> = {
  entry: 1,
  exploit: 2,
  impact: 3,
};

function categoryToStage(category: NormalizedCategory): AttackStage {
  switch (category) {
    case 'auth':
      return 'entry';
    case 'secrets':
      return 'impact';
    case 'ssrf':
    case 'injection':
    case 'cve':
    case 'misconfig':
    case 'other':
      return 'exploit';
  }
}

function getFindingSources(finding: NormalizedFinding): ScannerSource[] {
  return [finding.source, ...(finding.alsoDetectedBy ?? [])];
}

function collectEngines(findings: NormalizedFinding[]): ScannerSource[] {
  const ordered: ScannerSource[] = [];
  for (const finding of findings) {
    for (const source of getFindingSources(finding)) {
      if (!ordered.includes(source)) {
        ordered.push(source);
      }
    }
  }
  return ordered;
}

function getServiceBucket(file: string): string {
  const normalized = file.replace(/\\/g, '/');
  const monorepoMatch = normalized.match(/^((?:services|apps|packages|microservices)\/[^/]+)\//i);
  if (monorepoMatch) {
    return monorepoMatch[1];
  }
  return 'root';
}

function describeEdge(from: NormalizedFinding, to: NormalizedFinding): string {
  if (from.category === 'auth' && to.category === 'injection') {
    return 'Unauthenticated caller reaches SQL/command injection sink';
  }
  if (from.category === 'auth' && to.category === 'ssrf') {
    return 'Unauthenticated caller controls outbound request target';
  }
  if (from.category === 'auth' && to.category === 'cve') {
    return `Unauthenticated route runs on vulnerable dependency (${to.ruleId})`;
  }
  if (from.category === 'auth' && to.category === 'secrets') {
    return 'Unauthenticated route exposes or uses hardcoded secret';
  }
  if (from.category === 'cve' && to.category === 'secrets') {
    return `Vulnerable dependency (${from.ruleId}) chained with exposed secret in same service`;
  }
  if (from.category === 'ssrf' && to.category === 'secrets') {
    return 'SSRF pivot can leak internal credentials or exposed service secrets';
  }
  if (from.category === 'injection' && to.category === 'secrets') {
    return 'Injection exploit enables credential and secret exfiltration';
  }
  if (from.category === 'cve' && (to.category === 'injection' || to.category === 'ssrf')) {
    return `Vulnerable dependency (${from.ruleId}) compounds ${to.category} exploit surface`;
  }
  if ((from.category === 'injection' || from.category === 'ssrf') && to.category === 'cve') {
    return `${from.category.toUpperCase()} sink paired with vulnerable dependency (${to.ruleId})`;
  }
  if (from.category === 'ssrf' && to.category === 'injection') {
    return 'Chained outbound request and raw SQL execution in same scope';
  }
  if (from.category === to.category) {
    return `Additional ${to.category} sink in the same attack path`;
  }
  return `Flows from ${from.ruleId} (${from.source}) into ${to.ruleId} (${to.source})`;
}

function computeChainSeverity(
  findings: NormalizedFinding[],
  crossEngineMerged: boolean
): { severity: Severity; escalated: boolean } {
  let maxSeverity: Severity = 'LOW';
  for (const finding of findings) {
    if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[maxSeverity]) {
      maxSeverity = finding.severity;
    }
  }

  const hasAuthGap = findings.some((f) => f.category === 'auth');
  const hasExploitSink = findings.some(
    (f) => f.category === 'ssrf' || f.category === 'injection' || f.category === 'cve'
  );
  const hasSecrets = findings.some((f) => f.category === 'secrets');

  // Escalate to CRITICAL* when an unauthenticated route chains into an active exploit sink,
  // OR when cross-engine findings link an exploit/CVE with an exposed secret in the same service.
  if (crossEngineMerged && hasExploitSink && (hasSecrets || hasAuthGap)) {
    return { severity: 'CRITICAL', escalated: true };
  }
  if (crossEngineMerged && findings.length > 1 && maxSeverity !== 'CRITICAL') {
    return { severity: 'CRITICAL', escalated: true };
  }
  if (hasAuthGap && hasExploitSink && maxSeverity !== 'CRITICAL') {
    return { severity: 'CRITICAL', escalated: true };
  }

  return { severity: maxSeverity, escalated: false };
}

function buildChainTitle(
  findings: NormalizedFinding[],
  scope: ChainScope,
  crossEngineMerged: boolean
): string {
  const categories = new Set(findings.map((f) => f.category));

  if (findings.length === 1) {
    return findings[0].ruleName;
  }

  if (crossEngineMerged) {
    if (categories.has('cve') && categories.has('secrets')) {
      return 'Cross-Engine CVE + Exposed Secret Chain';
    }
    if (categories.has('injection') && categories.has('secrets')) {
      return 'Cross-Engine SQLi/Injection + Exposed Secret Chain';
    }
    if (categories.has('ssrf') && categories.has('secrets')) {
      return 'Cross-Engine SSRF + Exposed Secret Chain';
    }
    if (categories.has('cve') && (categories.has('injection') || categories.has('ssrf'))) {
      return 'Cross-Engine CVE + Active Exploit Chain';
    }
    return `Cross-Engine Service Attack Chain (${findings.length} findings)`;
  }

  if (categories.has('auth') && categories.has('injection') && categories.has('ssrf')) {
    return 'Unauthenticated Multi-Vector Exploit Chain (SSRF + SQLi)';
  }
  if (categories.has('auth') && categories.has('injection')) {
    return 'Unauthenticated SQL Injection Chain';
  }
  if (categories.has('auth') && categories.has('ssrf')) {
    return 'Unauthenticated SSRF Chain';
  }
  if (categories.has('auth') && categories.has('secrets')) {
    return 'Unauthenticated Route with Hardcoded Secret';
  }
  if (categories.has('ssrf') && categories.has('secrets')) {
    return 'SSRF + Hardcoded Credential Exposure Chain';
  }
  if (categories.has('injection') && categories.has('secrets')) {
    return 'SQL Injection + Hardcoded Credential Chain';
  }

  if (categories.size === 1) {
    const only = findings[0];
    if (only.category === 'cve') {
      return `Vulnerable Dependencies in ${only.file} (${findings.length} CVEs)`;
    }
    return `Multiple ${only.ruleName} Findings (${findings.length})`;
  }

  if (scope === 'route') {
    return `Multi-Step Route Attack Chain (${findings.length} findings)`;
  }
  if (scope === 'service') {
    return `Multi-Step Service Attack Chain (${findings.length} findings)`;
  }
  return `Multi-Step File Attack Chain (${findings.length} findings)`;
}

function buildAttackPath(
  orderedFindings: NormalizedFinding[],
  route?: { method: string; path: string; framework: RouteFramework }
): string {
  const steps: string[] = [];

  if (route) {
    const hasMissingAuth = orderedFindings.some((f) => f.ruleId === 'GP-101');
    const routeLabel = hasMissingAuth
      ? `${route.method} ${route.path} (no auth)`
      : `${route.method} ${route.path}`;
    steps.push(routeLabel);
  }

  const seenLabels = new Set<string>();
  for (const finding of orderedFindings) {
    if (route && finding.ruleId === 'GP-101') {
      continue;
    }
    const sourceSuffix = finding.source === 'native' ? '' : ` [${finding.source}]`;
    const stepLabel = `${finding.ruleId} ${finding.ruleName}${sourceSuffix}`;
    if (!seenLabels.has(stepLabel)) {
      seenLabels.add(stepLabel);
      steps.push(stepLabel);
    }
  }

  if (steps.length === 0 && orderedFindings.length > 0) {
    steps.push(`${orderedFindings[0].ruleId} ${orderedFindings[0].ruleName}`);
  }

  return steps.join(' -> ');
}

function getGroupKey(finding: NormalizedFinding): { key: string; scope: ChainScope } {
  if (finding.route) {
    return {
      key: `route::${finding.file}::${finding.route.framework}::${finding.route.method}::${finding.route.path}`,
      scope: 'route',
    };
  }
  return {
    key: `file::${finding.file}`,
    scope: 'file',
  };
}

interface WorkingGroup {
  scope: ChainScope;
  serviceBucket: string;
  findings: NormalizedFinding[];
  crossEngineMerged: boolean;
}

function hasDistinctEngineOverlap(a: WorkingGroup, b: WorkingGroup): boolean {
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

/**
 * Tier 2: Connects complementary cross-engine findings across files in the same service/repo
 * (e.g. a Trivy CVE or Semgrep SQLi/SSRF finding linked with a Gitleaks secret in the same service).
 */
function mergeCrossEngineServiceGroups(groups: WorkingGroup[]): WorkingGroup[] {
  const byService = new Map<string, WorkingGroup[]>();
  for (const group of groups) {
    const list = byService.get(group.serviceBucket);
    if (list) {
      list.push(group);
    } else {
      byService.set(group.serviceBucket, [group]);
    }
  }

  const output: WorkingGroup[] = [];

  for (const serviceGroups of byService.values()) {
    const consumed = new Set<WorkingGroup>();

    const exploitGroups = serviceGroups.filter((g) =>
      g.findings.some(
        (f) =>
          f.category === 'injection' ||
          f.category === 'ssrf' ||
          (f.category === 'cve' && (f.severity === 'CRITICAL' || f.severity === 'HIGH'))
      )
    );

    const secretGroups = serviceGroups.filter(
      (g) =>
        g.scope === 'file' &&
        g.findings.every((f) => f.category === 'secrets')
    );

    // 1. Link cross-engine secret groups with the highest-priority exploit/CVE group in the same service
    for (const secretGroup of secretGroups) {
      const compatibleExploit = exploitGroups.find(
        (exp) => !consumed.has(exp) && hasDistinctEngineOverlap(exp, secretGroup)
      );
      if (compatibleExploit) {
        compatibleExploit.findings.push(...secretGroup.findings);
        compatibleExploit.scope = 'service';
        compatibleExploit.crossEngineMerged = true;
        consumed.add(secretGroup);
      }
    }

    // 2. Link a Trivy CRITICAL/HIGH CVE group with a different-engine active route/exploit group
    const cveGroups = serviceGroups.filter(
      (g) =>
        !consumed.has(g) &&
        g.findings.some((f) => f.category === 'cve' && (f.severity === 'CRITICAL' || f.severity === 'HIGH'))
    );
    const activeRouteExploitGroups = serviceGroups.filter(
      (g) =>
        !consumed.has(g) &&
        !cveGroups.includes(g) &&
        g.findings.some(
          (f) => f.category === 'injection' || f.category === 'ssrf' || f.category === 'auth'
        )
    );

    for (const cveGroup of cveGroups) {
      const compatibleRoute = activeRouteExploitGroups.find(
        (rg) => !consumed.has(rg) && hasDistinctEngineOverlap(rg, cveGroup)
      );
      if (compatibleRoute) {
        compatibleRoute.findings.push(...cveGroup.findings);
        compatibleRoute.scope = 'service';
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

/**
 * Connects findings inside the same route, file, or cross-engine service scope into
 * unified, stage-ordered Attack Chains.
 */
export function buildChainGraph(
  appMap: AppMap,
  options: ChainGraphOptions = {}
): ChainGraphReport {
  const normalizedFindings = options.findings ?? normalizeNativeFindings(appMap);

  const grouped = new Map<string, WorkingGroup>();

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
        crossEngineMerged: false,
      });
    }
  }

  const mergedGroups = mergeCrossEngineServiceGroups([...grouped.values()]);
  const rawChains: Omit<AttackChain, 'id'>[] = [];

  for (const { scope, findings, crossEngineMerged } of mergedGroups) {
    const orderedFindings = [...findings].sort((a, b) => {
      const stageDiff =
        STAGE_ORDER[categoryToStage(a.category)] - STAGE_ORDER[categoryToStage(b.category)];
      if (stageDiff !== 0) {
        return stageDiff;
      }
      const fileDiff = a.file.localeCompare(b.file);
      if (fileDiff !== 0) {
        return fileDiff;
      }
      return a.line - b.line || a.column - b.column;
    });

    const nodes: ChainNode[] = orderedFindings.map((finding, idx) => ({
      id: `node-${idx + 1}`,
      stage: categoryToStage(finding.category),
      finding,
    }));

    const edges: ChainEdge[] = [];
    for (let i = 0; i < nodes.length - 1; i += 1) {
      edges.push({
        from: nodes[i].id,
        to: nodes[i + 1].id,
        label: describeEdge(nodes[i].finding, nodes[i + 1].finding),
      });
    }

    const { severity, escalated } = computeChainSeverity(orderedFindings, crossEngineMerged);
    const first = orderedFindings[0];
    const route = orderedFindings.find((f) => f.route)?.route;
    const files = [...new Set(orderedFindings.map((f) => f.file))];
    const chainEngines = collectEngines(orderedFindings);

    const ruleIds: string[] = [];
    const docsUrls: string[] = [];
    for (const finding of orderedFindings) {
      if (!ruleIds.includes(finding.ruleId)) {
        ruleIds.push(finding.ruleId);
      }
      if (!docsUrls.includes(finding.docsUrl)) {
        docsUrls.push(finding.docsUrl);
      }
    }

    const primaryFinding = [...orderedFindings].sort(
      (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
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
      ...(route ? { route } : {}),
      ruleIds,
      primaryRuleId: primaryFinding.ruleId,
      primaryDocsUrl: primaryFinding.docsUrl,
      docsUrls,
      nodes,
      edges,
      findings: orderedFindings,
      attackPath: buildAttackPath(orderedFindings, route),
    });
  }

  rawChains.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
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

  const chains: AttackChain[] = rawChains.map((chain, index) => ({
    id: `CHAIN-${String(index + 1).padStart(3, '0')}`,
    ...chain,
  }));

  const bySeverity: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  for (const chain of chains) {
    bySeverity[chain.severity] += 1;
  }

  const reportEngines: ScannerSource[] =
    options.engines && options.engines.length > 0
      ? [...new Set(options.engines)]
      : ['native', ...collectEngines(normalizedFindings).filter((e) => e !== 'native')];

  return {
    rootDir: appMap.rootDir,
    engines: reportEngines,
    totalFiles: appMap.summary.totalFiles,
    totalRoutes: appMap.summary.totalRoutes,
    totalFindings: normalizedFindings.length,
    totalChains: chains.length,
    multiStepChains: chains.filter((c) => c.findings.length > 1).length,
    chains,
    bySeverity,
  };
}
