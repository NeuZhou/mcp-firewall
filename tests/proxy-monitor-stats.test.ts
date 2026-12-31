// ClawGuard — Tests: MCP Firewall Proxy monitor-mode counters

import { describe, it, beforeEach } from 'node:test';
import * as assert from 'node:assert';
import { McpFirewallProxy } from '../src/proxy';
import { clearDescriptionPins } from '../src/scanner';
import { clearDataFlowLog } from '../src/policy';
import { FirewallConfig, JsonRpcRequest } from '../src/types';

function enforceConfig(): FirewallConfig {
  return {
    mode: 'enforce',
    transports: [{ type: 'stdio' }],
    defaults: { policy: 'monitor' },
    servers: [
      {
        name: 'filesystem',
        policy: 'approve-writes',
        tools: {
          delete_file: { action: 'block' },
          write_file: { action: 'approve' },
        },
      },
    ],
    detection: {
      injection_scanning: true,
      rug_pull_detection: true,
      parameter_sanitization: true,
      output_validation: true,
    },
    alerts: { console: true, webhook: null },
  };
}

function toolCallRequest(
  name: string,
  args: Record<string, unknown>,
  id: number = 1,
): JsonRpcRequest {
  return {
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: { name, arguments: args },
  };
}

describe('MCP Firewall Proxy: monitor-mode policy counters', () => {
  let proxy: McpFirewallProxy;

  beforeEach(() => {
    clearDescriptionPins();
    clearDataFlowLog();
    proxy = new McpFirewallProxy({ ...enforceConfig(), mode: 'monitor' });
  });

  it('does not count forwarded calls as blocked or pending approval', () => {
    const actions: string[] = [];
    proxy.onEvent((event) => actions.push(event.action));

    const blockedPolicy = proxy.interceptClientToServer(
      toolCallRequest('delete_file', { path: '/x' }),
      'filesystem',
    );
    const approvePolicy = proxy.interceptClientToServer(
      toolCallRequest('write_file', { path: '/x', content: 'hello' }),
      'filesystem',
    );

    assert.strictEqual(blockedPolicy.action, 'forward');
    assert.strictEqual(approvePolicy.action, 'forward');

    const stats = proxy.getStats();
    assert.strictEqual(stats.blocked, 0);
    assert.strictEqual(stats.pendingApproval, 0);
    assert.deepStrictEqual(actions, ['modify', 'modify']);
  });
});
