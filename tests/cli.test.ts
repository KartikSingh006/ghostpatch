import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createProgram } from '../src/cli.js';

const tempDirs: string[] = [];

function createTempDir(files: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), 'ghostpatch-cli-test-'));
  tempDirs.push(dir);

  for (const [relPath, content] of Object.entries(files)) {
    writeFileSync(join(dir, relPath), content, 'utf8');
  }

  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  process.exitCode = undefined;
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('CLI default scan command', () => {
  it('accepts direct path argument without explicit scan subcommand', async () => {
    const dir = createTempDir({
      'app.js': "const key = 'sk-proj-demo1234567890abcdef1234567890';\n",
    });

    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const program = createProgram();
    program.exitOverride();

    await program.parseAsync(['node', 'ghostpatch', dir]);

    expect(process.exitCode).toBeUndefined();
    expect(errSpy).not.toHaveBeenCalled();
    const output = logSpy.mock.calls.map((c) => c.join(' ')).join('\n');
    expect(output).toContain(dir);
    expect(output).toContain('GP-104');
  });

  it('accepts explicit scan subcommand with path argument', async () => {
    const dir = createTempDir({
      'app.js': "const key = 'sk-proj-demo1234567890abcdef1234567890';\n",
    });

    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const program = createProgram();
    program.exitOverride();

    await program.parseAsync(['node', 'ghostpatch', 'scan', dir]);

    expect(process.exitCode).toBeUndefined();
    expect(errSpy).not.toHaveBeenCalled();
    const output = logSpy.mock.calls.map((c) => c.join(' ')).join('\n');
    expect(output).toContain(dir);
    expect(output).toContain('GP-104');
  });

  it('supports --fix option with default scan command', async () => {
    const dir = createTempDir({
      'app.js': "const OPENAI_API_KEY = 'sk-proj-demo1234567890abcdef1234567890';\n",
    });

    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});

    const program = createProgram();
    program.exitOverride();

    await program.parseAsync(['node', 'ghostpatch', dir, '--fix']);

    expect(process.exitCode).toBeUndefined();
    const patched = readFileSync(join(dir, 'app.js'), 'utf8');
    expect(patched).toContain("process.env.OPENAI_API_KEY ?? ''");
  });

  it('still supports --check-deps without running a scan', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const program = createProgram();
    program.exitOverride();

    await program.parseAsync(['node', 'ghostpatch', '--check-deps']);

    expect(process.exitCode).toBeUndefined();
    expect(errSpy).not.toHaveBeenCalled();
    const output = logSpy.mock.calls.map((c) => c.join(' ')).join('\n');
    expect(output).toContain('GhostPatch Scanner Engine Dependencies');
    expect(output).not.toContain('Attack Chain Summary');
  });
});
