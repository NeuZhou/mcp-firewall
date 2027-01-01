// ClawGuard — Tests: MCP Firewall CLI config resolution

import { describe, it } from 'node:test';
import * as assert from 'node:assert';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { resolveConfig } from '../src/cli';
import { DEFAULT_FIREWALL_CONFIG } from '../src/policy';

function withTempDir(fn: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-fw-cli-'));
  const originalCwd = process.cwd();
  process.chdir(dir);
  try {
    fn(dir);
  } finally {
    process.chdir(originalCwd);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function captureExit(fn: () => void): { code: number | undefined; stderr: string } {
  const originalExit = process.exit;
  const originalWrite = process.stderr.write.bind(process.stderr);
  let stderr = '';
  let code: number | undefined;

  (process as unknown as { exit: (c?: number) => never }).exit = ((c?: number) => {
    code = c ?? 0;
    throw new Error('__EXIT__');
  }) as typeof process.exit;
  (process.stderr as unknown as { write: (chunk: string) => boolean }).write = (chunk: string) => {
    stderr += chunk;
    return true;
  };

  try {
    assert.throws(fn, /__EXIT__/);
  } finally {
    (process as unknown as { exit: typeof process.exit }).exit = originalExit;
    (process.stderr as unknown as { write: typeof process.stderr.write }).write = originalWrite;
  }

  return { code, stderr };
}

describe('MCP Firewall CLI: resolveConfig', () => {
  it('uses default config without mutating DEFAULT_FIREWALL_CONFIG', () => {
    withTempDir(() => {
      const originalMode = DEFAULT_FIREWALL_CONFIG.mode;
      const originalScanning = DEFAULT_FIREWALL_CONFIG.detection.injection_scanning;
      const config = resolveConfig({});

      assert.strictEqual(config.mode, originalMode);
      assert.notStrictEqual(config, DEFAULT_FIREWALL_CONFIG);
      assert.notStrictEqual(config.detection, DEFAULT_FIREWALL_CONFIG.detection);

      config.detection.injection_scanning = false;
      assert.strictEqual(DEFAULT_FIREWALL_CONFIG.detection.injection_scanning, originalScanning);
    });
  });

  it('applies --mode override without mutating DEFAULT_FIREWALL_CONFIG', () => {
    withTempDir(() => {
      const config = resolveConfig({ mode: 'enforce' });
      assert.strictEqual(config.mode, 'enforce');
      assert.strictEqual(DEFAULT_FIREWALL_CONFIG.mode, 'monitor');
    });
  });

  it('rejects an unknown --mode value instead of falling back to monitor', () => {
    withTempDir(() => {
      const { code, stderr } = captureExit(() => resolveConfig({ mode: 'enforc' }));
      assert.strictEqual(code, 1);
      assert.match(stderr, /Invalid mode: enforc/);
      assert.strictEqual(DEFAULT_FIREWALL_CONFIG.mode, 'monitor');
    });
  });

  it('loads a config file and applies --mode override', () => {
    withTempDir((dir) => {
      const configPath = path.join(dir, 'firewall.yaml');
      fs.writeFileSync(
        configPath,
        'firewall:\n  mode: monitor\n  alerts:\n    webhook: "https://example.com/hook # not a comment" # real comment\n',
      );
      const config = resolveConfig({ configPath, mode: 'enforce' });
      assert.strictEqual(config.mode, 'enforce');
      assert.strictEqual(config.alerts.webhook, 'https://example.com/hook # not a comment');
    });
  });

  it('rejects a config file with an unknown mode', () => {
    withTempDir((dir) => {
      const configPath = path.join(dir, 'firewall.yaml');
      fs.writeFileSync(configPath, 'firewall:\n  mode: bogus\n');
      const { code, stderr } = captureExit(() => resolveConfig({ configPath }));
      assert.strictEqual(code, 1);
      assert.match(stderr, /Invalid firewall mode "bogus"/);
    });
  });

  it('rejects a config file found at a default location with an unknown mode', () => {
    withTempDir((dir) => {
      fs.writeFileSync(path.join(dir, 'firewall.yaml'), 'firewall:\n  mode: bogus\n');
      const { code, stderr } = captureExit(() => resolveConfig({}));
      assert.strictEqual(code, 1);
      assert.match(stderr, /Invalid firewall mode "bogus"/);
      assert.strictEqual(DEFAULT_FIREWALL_CONFIG.mode, 'monitor');
    });
  });
});
