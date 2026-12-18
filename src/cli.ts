#!/usr/bin/env node
import { existsSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Command } from 'commander';
import chalk from 'chalk';
import ora from 'ora';
import { mapApp } from './scanner/mapApp.js';
import {
  detectExternalEngines,
  runExternalScanners,
  type ScannerSource,
} from './scanner/externalScanners.js';
import { normalizeAllFindings } from './scanner/normalize.js';
import { buildChainGraph } from './analyzer/chainGraph.js';
import { printDepsStatus, printTerminalReport } from './reporter/terminal.js';
import {
  applyPatches,
  collectManualRemediations,
  generatePatches,
  printManualRemediations,
  printPatches,
} from './reporter/patch.js';

export interface ScanOptions {
  fix: boolean;
}

export function createProgram(): Command {
  const program = new Command();

  program
    .name('ghostpatch')
    .description('Universal local-first polyglot attack-chain orchestrator and auto-patcher CLI')
    .version('0.1.0')
    .option('--check-deps', 'Check availability of external engines (gitleaks, trivy, semgrep)');

  program
    .command('scan', { isDefault: true })
    .description('Scan a codebase for multi-step attack chains across native and external engines')
    .argument('[path]', 'Path to the file or directory to scan', '.')
    .option('-f, --fix', 'Automatically apply safe local JS/TS security patches', false)
    .action(async (targetPath: string, options: ScanOptions) => {
      if (program.opts<{ checkDeps?: boolean }>().checkDeps) {
        const statuses = detectExternalEngines();
        printDepsStatus(statuses);
        return;
      }

      const resolvedPath = resolve(process.cwd(), targetPath);

      console.log(
        `\n${chalk.bold.cyan('ghostpatch')} ${chalk.dim('v0.1.0')} ${chalk.dim('— universal local-first attack-chain orchestrator')}`
      );
      console.log(`${chalk.dim('Target:')} ${chalk.white(resolvedPath)}`);
      if (options.fix) {
        console.log(`${chalk.dim('Mode:')}   ${chalk.yellow('scan + safe local JS/TS auto-fix')}`);
      }
      console.log();

      if (!existsSync(resolvedPath)) {
        console.error(chalk.red(`Error: Path does not exist: ${resolvedPath}`));
        process.exitCode = 1;
        return;
      }

      const spinner = ora({
        text: `Scanning ${chalk.cyan(targetPath)} with native and installed external engines...`,
        color: 'cyan',
      }).start();

      try {
        // Run native JS/TS scanner alongside any installed external engines (gitleaks, trivy, semgrep)
        const externalPromise = runExternalScanners(resolvedPath);
        const appMap = mapApp(resolvedPath);
        const externalBatch = await externalPromise;

        const enginesUsed: ScannerSource[] = ['native', ...externalBatch.enginesRan];

        spinner.text = 'Normalizing, deduplicating, and linking cross-engine attack chains...';
        const normalizedFindings = normalizeAllFindings(appMap, externalBatch.results);
        const report = buildChainGraph(appMap, {
          findings: normalizedFindings,
          engines: enginesUsed,
        });

        spinner.succeed(
          chalk.green(
            `Ran ${chalk.bold(enginesUsed.join(' · '))} — linked ${chalk.bold(String(report.totalFindings))} finding(s) into ${chalk.bold(String(report.totalChains))} attack chain(s).`
          )
        );

        const engineErrors = externalBatch.results.filter((r) => r.error);
        for (const failed of engineErrors) {
          console.log(
            chalk.dim(`Note: ${failed.engine} skipped (${failed.error})`)
          );
        }

        printTerminalReport(report, {
          fixMode: options.fix,
          targetArg: targetPath,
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
              color: 'yellow',
            }).start();

            const applyResult = applyPatches(patches);
            fixSpinner.succeed(
              chalk.green(
                `Applied ${chalk.bold(String(applyResult.totalChanges))} fix(es) across ${chalk.bold(String(applyResult.totalFilesPatched))} JS/TS file(s).`
              )
            );
            console.log();
            printPatches(patches, true);
          } else {
            console.log(
              chalk.dim('No auto-patchable native JS/TS findings to modify.')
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
        spinner.fail(chalk.red('Scan failed.'));
        const message = error instanceof Error ? error.message : String(error);
        console.error(chalk.red(message));
        process.exitCode = 1;
      }
    });

  return program;
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }

  try {
    const entryRealPath = realpathSync(entry);
    const currentRealPath = realpathSync(fileURLToPath(import.meta.url));
    if (process.platform === 'win32') {
      return entryRealPath.toLowerCase() === currentRealPath.toLowerCase();
    }
    return entryRealPath === currentRealPath;
  } catch {
    return import.meta.url === pathToFileURL(resolve(entry)).href;
  }
}

if (isDirectExecution()) {
  const program = createProgram();
  program.parseAsync(process.argv).catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(chalk.red(`Unexpected error: ${message}`));
    process.exitCode = 1;
  });
}
