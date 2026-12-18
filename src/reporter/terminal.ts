import chalk from 'chalk';
import type { AttackChain, ChainGraphReport } from '../analyzer/chainGraph.js';
import type { EngineStatus, ScannerSource } from '../scanner/externalScanners.js';
import type { Severity } from '../scanner/rules.js';

export interface TerminalReportOptions {
  fixMode?: boolean;
  targetArg?: string;
}

const ANSI_REGEX = /\u001b\[[0-9;]*m/g;

function stripAnsi(text: string): string {
  return text.replace(ANSI_REGEX, '');
}

function padCell(text: string, width: number): string {
  const visibleLength = stripAnsi(text).length;
  if (visibleLength >= width) {
    return text;
  }
  return `${text}${' '.repeat(width - visibleLength)}`;
}

function truncatePlain(text: string, maxLength: number): string {
  if (text.length <= maxLength) {
    return text;
  }
  return `${text.slice(0, maxLength - 1)}…`;
}

function formatSeverityBadge(severity: Severity, escalated = false): string {
  const suffix = escalated ? '*' : '';
  switch (severity) {
    case 'CRITICAL':
      return chalk.bgRed.white.bold(` CRITICAL${suffix} `);
    case 'HIGH':
      return chalk.red.bold(`HIGH${suffix}`);
    case 'MEDIUM':
      return chalk.yellow.bold(`MEDIUM${suffix}`);
    case 'LOW':
      return chalk.blue.bold(`LOW${suffix}`);
  }
}

function formatTarget(chain: AttackChain): string {
  if (chain.route) {
    return `${chain.route.method} ${chain.route.path}`;
  }
  if (chain.files.length > 1) {
    return `${chain.files[0]} (+${chain.files.length - 1})`;
  }
  const line = chain.findings[0]?.line;
  return line ? `${chain.file}:${line}` : chain.file;
}

function formatEnginesList(engines: readonly ScannerSource[]): string {
  const list = engines.length > 0 ? engines : (['native'] as const);
  return list.map((engine) => chalk.cyan(engine)).join(chalk.dim(' · '));
}

function renderSummaryTable(chains: AttackChain[]): string {
  const headers = ['ID', 'Severity', 'Rules', 'Target', 'Attack Chain', 'Fix Link'];

  const rows = chains.map((chain) => [
    chalk.bold.cyan(chain.id),
    formatSeverityBadge(chain.severity, chain.escalated),
    chalk.yellow(truncatePlain(chain.ruleIds.join(' -> '), 34)),
    chalk.white(truncatePlain(formatTarget(chain), 28)),
    chalk.white(truncatePlain(chain.title, 38)),
    chalk.blue.underline(chain.primaryDocsUrl),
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

  const makeBorder = (left: string, mid: string, right: string): string =>
    chalk.dim(`${left}${widths.map((w) => '─'.repeat(w + 2)).join(mid)}${right}`);

  const formatRow = (cells: string[], isHeader = false): string => {
    const formatted = cells.map((cell, idx) => {
      const styled = isHeader ? chalk.bold.white(cell) : cell;
      return ` ${padCell(styled, widths[idx])} `;
    });
    return `${chalk.dim('│')}${formatted.join(chalk.dim('│'))}${chalk.dim('│')}`;
  };

  const lines = [
    makeBorder('┌', '┬', '┐'),
    formatRow(headers, true),
    makeBorder('├', '┼', '┤'),
    ...rows.map((row) => formatRow(row)),
    makeBorder('└', '┴', '┘'),
  ];

  return lines.join('\n');
}

function renderChainDetails(chains: AttackChain[]): string {
  const blocks: string[] = [];

  for (const chain of chains) {
    const lines: string[] = [];
    const scopeLabel = chain.route
      ? `${chain.route.framework} ${chain.route.method} ${chain.route.path}`
      : chain.files.join(', ');

    lines.push(
      `${chalk.bold.cyan(chain.id)} ${formatSeverityBadge(chain.severity, chain.escalated)} ${chalk.bold.white(chain.title)}`
    );
    lines.push(
      `  ${chalk.dim('Scope:')}   ${chalk.white(scopeLabel)} ${chalk.dim(`(${chain.scope} · ${chain.engines.join(' + ')})`)}`
    );
    lines.push(`  ${chalk.dim('Path:')}    ${chalk.magenta(chain.attackPath)}`);

    for (let i = 0; i < chain.nodes.length; i += 1) {
      const node = chain.nodes[i];
      const f = node.finding;
      const isLast = i === chain.nodes.length - 1;
      const prefix = isLast ? '└─' : '├─';
      const contPrefix = isLast ? '   ' : '│  ';
      const corroborated =
        f.alsoDetectedBy && f.alsoDetectedBy.length > 0
          ? chalk.dim(` (+${f.alsoDetectedBy.join(', ')})`)
          : '';

      lines.push(
        `  ${chalk.dim(prefix)} [${chalk.cyan(`${node.stage}/${f.source}`)}] ${chalk.bold(f.ruleId)} ${f.ruleName}${corroborated} ${chalk.dim(`(${f.file}:${f.line})`)}`
      );
      if (f.snippet) {
        lines.push(`  ${chalk.dim(contPrefix)} ${chalk.gray(f.snippet)}`);
      }
      if (f.source !== 'native' && f.remediation) {
        lines.push(`  ${chalk.dim(contPrefix)} ${chalk.dim('Remediation:')} ${chalk.white(f.remediation)}`);
      }
      const edge = chain.edges[i];
      if (edge) {
        lines.push(`  ${chalk.dim('│  ')} ${chalk.dim(`↳ ${edge.label}`)}`);
      }
    }

    lines.push(
      `  ${chalk.dim('Fix:')}     ${chain.docsUrls.map((url) => chalk.blue.underline(url)).join(chalk.dim(', '))}`
    );

    blocks.push(lines.join('\n'));
  }

  return blocks.join('\n\n');
}

export function formatTerminalReport(
  report: ChainGraphReport,
  options: TerminalReportOptions = {}
): string {
  const sections: string[] = [];

  const sevParts = [
    chalk.red.bold(`${report.bySeverity.CRITICAL} CRITICAL`),
    chalk.yellow.bold(`${report.bySeverity.HIGH} HIGH`),
    chalk.cyan(`${report.bySeverity.MEDIUM} MEDIUM`),
    chalk.blue(`${report.bySeverity.LOW} LOW`),
  ].join(chalk.dim(' | '));

  sections.push(
    [
      chalk.bold.white('Attack Chain Summary'),
      `${chalk.dim('Engines:')} ${formatEnginesList(report.engines)}`,
      `${chalk.dim('Scanned:')} ${chalk.white(String(report.totalFiles))} JS/TS file(s), ${chalk.white(String(report.totalRoutes))} route(s)`,
      `${chalk.dim('Chains:')}  ${chalk.white(String(report.totalChains))} chain(s) (${chalk.white(String(report.multiStepChains))} multi-step) linked from ${chalk.white(String(report.totalFindings))} finding(s)`,
      `${chalk.dim('Risk:')}    ${sevParts}`,
    ].join('\n')
  );

  if (report.chains.length === 0) {
    sections.push(chalk.green('No attack chains or vulnerabilities detected.'));
    return sections.join('\n\n');
  }

  sections.push(renderSummaryTable(report.chains));
  sections.push(renderChainDetails(report.chains));

  if (report.chains.some((c) => c.escalated)) {
    sections.push(
      chalk.dim(
        '* Severity escalated to CRITICAL due to an unauthenticated entry point or cross-engine exploit chaining with an exposed secret/CVE.'
      )
    );
  }

  if (!options.fixMode) {
    const targetHint = options.targetArg && options.targetArg !== '.' ? ` ${options.targetArg}` : '';
    sections.push(
      chalk.yellow(
        `Tip: Run \`ghostpatch scan${targetHint} --fix\` to apply safe local JS/TS patches and view polyglot remediation guidance.`
      )
    );
  }

  return sections.join('\n\n');
}

export function printTerminalReport(
  report: ChainGraphReport,
  options: TerminalReportOptions = {}
): void {
  console.log(`\n${formatTerminalReport(report, options)}\n`);
}

export function formatDepsStatus(statuses: readonly EngineStatus[]): string {
  const lines: string[] = [
    chalk.bold.white('GhostPatch Scanner Engine Dependencies'),
    '',
    `  ${chalk.green('✓')} ${chalk.bold('native')}    ${chalk.green('installed')}  ${chalk.dim('(built-in JS/TS route, SSRF, SQLi & secret scanner)')}`,
  ];

  let installedExternal = 0;

  for (const status of statuses) {
    const name = status.engine.padEnd(9);
    if (status.installed && status.binaryPath) {
      installedExternal += 1;
      const where = status.source === 'cache' ? '~/.ghostpatch/bin' : 'PATH';
      lines.push(
        `  ${chalk.green('✓')} ${chalk.bold(name)} ${chalk.green('installed')}  ${chalk.dim(`(${where}: ${status.binaryPath})`)}`
      );
    } else {
      lines.push(
        `  ${chalk.yellow('✗')} ${chalk.bold(name)} ${chalk.yellow('missing')}    ${chalk.dim('Install:')} ${chalk.cyan(status.installHint)}`
      );
    }
  }

  lines.push('');
  if (installedExternal === 0) {
    lines.push(
      chalk.dim(
        'No external engines installed — GhostPatch gracefully falls back to its built-in native scanner.'
      )
    );
  } else {
    lines.push(
      chalk.green(
        `Ready: native + ${installedExternal} external engine(s) will run in parallel during \`ghostpatch scan\`.`
      )
    );
  }

  return lines.join('\n');
}

export function printDepsStatus(statuses: readonly EngineStatus[]): void {
  console.log(`\n${formatDepsStatus(statuses)}\n`);
}
