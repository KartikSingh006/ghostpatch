import { execFile } from 'node:child_process';
import { accessSync, constants, existsSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { delimiter, join, resolve } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export type ExternalEngineName = 'gitleaks' | 'trivy' | 'semgrep';
export type ScannerSource = 'native' | ExternalEngineName;

export interface EngineStatus {
  engine: ExternalEngineName;
  installed: boolean;
  binaryPath: string | null;
  source: 'cache' | 'path' | null;
  installHint: string;
}

export interface ExternalEngineResult {
  engine: ExternalEngineName;
  ran: boolean;
  exitCode: number | null;
  rawOutput: unknown;
  error?: string;
}

export interface ExternalScanBatchResult {
  enginesChecked: EngineStatus[];
  enginesRan: ExternalEngineName[];
  results: ExternalEngineResult[];
}

export type ExecCommandFn = (
  binary: string,
  args: string[],
  options: { timeout: number; maxBuffer: number }
) => Promise<{ stdout: string; stderr: string; exitCode: number }>;

export interface RunExternalScannersOptions {
  timeoutMs?: number;
  maxBufferBytes?: number;
  cacheDir?: string;
  envPath?: string;
  execCommand?: ExecCommandFn;
  engineStatuses?: EngineStatus[];
}

export const EXTERNAL_ENGINES: readonly ExternalEngineName[] = [
  'gitleaks',
  'trivy',
  'semgrep',
];

export const ENGINE_INSTALL_HINTS: Readonly<Record<ExternalEngineName, string>> = {
  gitleaks:
    process.platform === 'win32'
      ? 'winget install Gitleaks.Gitleaks  (or: brew install gitleaks)'
      : 'brew install gitleaks  (or: go install github.com/gitleaks/gitleaks/v8@latest)',
  trivy:
    process.platform === 'win32'
      ? 'winget install AquaSecurity.Trivy  (or: brew install trivy)'
      : 'brew install trivy  (or: curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh)',
  semgrep: 'pipx install semgrep  (or: brew install semgrep)',
};

export function getGhostpatchBinDir(): string {
  return join(homedir(), '.ghostpatch', 'bin');
}

function isExecutableFile(filePath: string): boolean {
  try {
    if (!existsSync(filePath) || !statSync(filePath).isFile()) {
      return false;
    }
    if (process.platform === 'win32') {
      return true;
    }
    accessSync(filePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function getCandidateNames(engine: ExternalEngineName): string[] {
  if (process.platform === 'win32') {
    const pathExt = (process.env.PATHEXT ?? '.EXE;.CMD;.BAT;.COM')
      .split(';')
      .map((ext) => ext.trim().toLowerCase())
      .filter(Boolean);
    return [engine, ...pathExt.map((ext) => `${engine}${ext}`)];
  }
  return [engine];
}

/**
 * Checks whether an external scanner binary exists in `~/.ghostpatch/bin/` or on `PATH`.
 */
export function resolveEngineBinary(
  engine: ExternalEngineName,
  options: { cacheDir?: string; envPath?: string } = {}
): { binaryPath: string | null; source: 'cache' | 'path' | null } {
  const candidates = getCandidateNames(engine);
  const cacheDir = options.cacheDir ?? getGhostpatchBinDir();

  for (const name of candidates) {
    const cachedCandidate = join(cacheDir, name);
    if (isExecutableFile(cachedCandidate)) {
      return { binaryPath: cachedCandidate, source: 'cache' };
    }
  }

  const rawPath = options.envPath ?? process.env.PATH ?? '';
  const pathDirs = rawPath.split(delimiter).filter(Boolean);

  for (const dir of pathDirs) {
    for (const name of candidates) {
      const candidate = join(dir, name);
      if (isExecutableFile(candidate)) {
        return { binaryPath: candidate, source: 'path' };
      }
    }
  }

  return { binaryPath: null, source: null };
}

/**
 * Detects availability of gitleaks, trivy, and semgrep on PATH or in ~/.ghostpatch/bin/.
 */
export function detectExternalEngines(
  options: { cacheDir?: string; envPath?: string } = {}
): EngineStatus[] {
  return EXTERNAL_ENGINES.map((engine) => {
    const { binaryPath, source } = resolveEngineBinary(engine, options);
    return {
      engine,
      installed: binaryPath !== null,
      binaryPath,
      source,
      installHint: ENGINE_INSTALL_HINTS[engine],
    };
  });
}

export function buildEngineArgs(engine: ExternalEngineName, targetPath: string): string[] {
  const resolved = resolve(targetPath);
  switch (engine) {
    case 'gitleaks':
      return ['detect', '--source', resolved, '--report-format', 'json', '--report-path', '-', '--no-git'];
    case 'trivy':
      return ['fs', '--format', 'json', '--quiet', resolved];
    case 'semgrep':
      return ['--config=auto', '--json', '--quiet', resolved];
  }
}

async function defaultExecCommand(
  binary: string,
  args: string[],
  options: { timeout: number; maxBuffer: number }
): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  try {
    const { stdout, stderr } = await execFileAsync(binary, args, {
      timeout: options.timeout,
      maxBuffer: options.maxBuffer,
      windowsHide: true,
    });
    return { stdout: String(stdout ?? ''), stderr: String(stderr ?? ''), exitCode: 0 };
  } catch (error) {
    const err = error as NodeJS.ErrnoException & {
      stdout?: string | Buffer;
      stderr?: string | Buffer;
      code?: number | string;
    };
    const exitCode = typeof err.code === 'number' ? err.code : 1;
    return {
      stdout: err.stdout ? String(err.stdout) : '',
      stderr: err.stderr ? String(err.stderr) : err.message ?? '',
      exitCode,
    };
  }
}

function parseJsonSafely(stdout: string): { parsed: unknown; ok: boolean } {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return { parsed: null, ok: true };
  }

  try {
    return { parsed: JSON.parse(trimmed), ok: true };
  } catch {
    // Some CLIs print non-JSON warnings before the JSON payload; extract the JSON block if present
    const firstBracket = trimmed.indexOf('[');
    const firstBrace = trimmed.indexOf('{');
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

async function runSingleEngine(
  status: EngineStatus,
  targetPath: string,
  execCommand: ExecCommandFn,
  timeout: number,
  maxBuffer: number
): Promise<ExternalEngineResult> {
  if (!status.installed || !status.binaryPath) {
    return {
      engine: status.engine,
      ran: false,
      exitCode: null,
      rawOutput: null,
    };
  }

  const args = buildEngineArgs(status.engine, targetPath);

  try {
    const { stdout, stderr, exitCode } = await execCommand(status.binaryPath, args, {
      timeout,
      maxBuffer,
    });

    const { parsed, ok } = parseJsonSafely(stdout);
    if (!ok) {
      return {
        engine: status.engine,
        ran: true,
        exitCode,
        rawOutput: null,
        error: stderr.trim() || `Failed to parse ${status.engine} JSON output (exit ${exitCode})`,
      };
    }

    // Gitleaks and Semgrep return exit code 1 when findings are detected, which is normal
    const acceptableExit =
      exitCode === 0 || (exitCode === 1 && (status.engine === 'gitleaks' || status.engine === 'semgrep'));

    if (!acceptableExit && parsed === null) {
      return {
        engine: status.engine,
        ran: true,
        exitCode,
        rawOutput: null,
        error: stderr.trim() || `${status.engine} exited with code ${exitCode}`,
      };
    }

    return {
      engine: status.engine,
      ran: true,
      exitCode,
      rawOutput: parsed,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      engine: status.engine,
      ran: false,
      exitCode: null,
      rawOutput: null,
      error: message,
    };
  }
}

/**
 * Runs all installed external scanners (gitleaks, trivy, semgrep) in parallel.
 * Gracefully falls back when none are installed or when an individual engine errors.
 */
export async function runExternalScanners(
  targetPath: string,
  options: RunExternalScannersOptions = {}
): Promise<ExternalScanBatchResult> {
  const enginesChecked =
    options.engineStatuses ??
    detectExternalEngines({
      cacheDir: options.cacheDir,
      envPath: options.envPath,
    });

  const installed = enginesChecked.filter((e) => e.installed && e.binaryPath);
  if (installed.length === 0) {
    return {
      enginesChecked,
      enginesRan: [],
      results: [],
    };
  }

  const execCommand = options.execCommand ?? defaultExecCommand;
  const timeout = options.timeoutMs ?? 120_000;
  const maxBuffer = options.maxBufferBytes ?? 50 * 1024 * 1024;

  const results = await Promise.all(
    installed.map((status) => runSingleEngine(status, targetPath, execCommand, timeout, maxBuffer))
  );

  const enginesRan = results.filter((r) => r.ran && !r.error).map((r) => r.engine);

  return {
    enginesChecked,
    enginesRan,
    results,
  };
}
