// ClawGuard — Tests: Prompt Injection Rule
// Ensures shared pattern regexes do not keep state between checks

import { describe, it } from 'node:test';
import * as assert from 'node:assert';
import { promptInjectionRule } from '../src/rules/prompt-injection';
import { RuleContext } from '../src/types';

function makeContext(): RuleContext {
  return {
    session: 'test',
    channel: 'test',
    timestamp: Date.now(),
    recentMessages: [],
    recentFindings: [],
  };
}

describe('MCP Firewall Prompt Injection Rule: repeated scans', () => {
  it('detects a Unicode escape sequence on every repeated scan', () => {
    const content = 'example \\u0041 value';
    for (let i = 0; i < 3; i += 1) {
      const findings = promptInjectionRule.check(content, 'inbound', makeContext());
      assert.ok(
        findings.some(f => f.description === 'Unicode escape sequence'),
        `Unicode escape should be detected on scan ${i + 1}`,
      );
    }
  });

  it('detects a hex escape sequence on every repeated scan', () => {
    const content = 'example \\x41 value';
    for (let i = 0; i < 3; i += 1) {
      const findings = promptInjectionRule.check(content, 'inbound', makeContext());
      assert.ok(
        findings.some(f => f.description === 'Hex escape sequence'),
        `Hex escape should be detected on scan ${i + 1}`,
      );
    }
  });
});
