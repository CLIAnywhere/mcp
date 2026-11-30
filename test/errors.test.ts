import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ERROR_CODES, McpError, errorText, isTransient, toToolError, type ErrorCode } from '../dist/errors.js';

test('every error code renders text that starts with the code itself', () => {
  for (const code of ERROR_CODES) {
    const text = errorText(new McpError(code, 'detail'));
    assert.ok(text.startsWith(`${code}: `), `${code} -> ${text}`);
    assert.ok(text.length > code.length + 10);
  }
});

test('each code carries the guidance the agent needs', () => {
  assert.match(errorText(new McpError('LOGIN_REQUIRED', 'x')), /Ask the user to run "npx clianywhere-mcp login"/);

  const unknownKey = errorText(new McpError('DEVICE_UNKNOWN', 'x', { accesskey: 'Cq9vT2xL8mNpK0abcdefghijklmnopqr' }));
  assert.match(unknownKey, /accesskey "Cq9vT2xL8mNp…"/);
  assert.doesNotMatch(unknownKey, /abcdefghijklmnopqr"/);
  assert.match(unknownKey, /Call list_devices/);
  assert.match(errorText(new McpError('DEVICE_UNKNOWN', 'x', { deviceCount: 3 })), /accesskey is missing.*account has 3 device\(s\)/);

  assert.match(errorText(new McpError('DEVICE_OFFLINE', 'x')), /offline/);
  assert.match(errorText(new McpError('DAEMON_TOO_OLD', 'x', { daemonVersion: '1.0.9' })), /version 1\.0\.9.*1\.1\.0 or later/);
  assert.match(errorText(new McpError('DAEMON_TOO_OLD', 'x')), /update the CLIAnywhere daemon/);

  const needCode = errorText(new McpError('SECURITY_CODE_REQUIRED', 'x'));
  assert.match(needCode, /Ask the user/);
  assert.match(needCode, /security_code/);
  assert.match(needCode, /Do not guess/);

  const wrongCode = errorText(new McpError('WRONG_SECURITY_CODE', 'x', { remainingAttempts: 9 }));
  assert.match(wrongCode, /9 attempts left/);
  assert.match(wrongCode, /Do not retry on your own/);
  // Missing details must not produce "undefined" in the text.
  assert.doesNotMatch(errorText(new McpError('WRONG_SECURITY_CODE', 'x')), /undefined/);

  const quota = errorText(new McpError('QUOTA_EXCEEDED', 'x', { used: 100, limit: 100, resetAt: Date.UTC(2026, 10, 25, 16, 0) / 1000 }));
  assert.match(quota, /\(100\/100 used today\)/);
  assert.match(quota, /resets at .*Beijing time/);
  assert.doesNotMatch(errorText(new McpError('QUOTA_EXCEEDED', 'x')), /undefined|NaN/);

  assert.match(errorText(new McpError('TASK_NOT_FOUND', 'x', { queryId: 'a'.repeat(32) })), /"a{32}"/);
  assert.match(errorText(new McpError('TOO_MANY_TASKS', 'x')), /list_tasks.*kill/);
  assert.match(errorText(new McpError('TIMEOUT', '25000 ms')), /TIMEOUT: No reply.*\(25000 ms\).*list_tasks/);
  assert.match(errorText(new McpError('NETWORK', 'ECONNRESET')), /NETWORK: .*ECONNRESET.*You can retry/);
  assert.match(errorText(new McpError('SERVER', 'boom')), /SERVER: .*boom/);
});

test('quota reset time is rendered in Beijing time', () => {
  // 2026-11-25 16:00 UTC is 2026-11-26 00:00 in Beijing.
  const text = errorText(new McpError('QUOTA_EXCEEDED', 'x', { used: 1, limit: 2, resetAt: Date.UTC(2026, 10, 25, 16, 0) / 1000 }));
  assert.match(text, /11\/26\/2026, 00:00 Beijing time/);
});

test('error details are copied and enumerable-free of secrets by convention', () => {
  const details = { accesskey: 'abc' };
  const err = new McpError('DEVICE_UNKNOWN', 'm', details);
  assert.equal(err.code, 'DEVICE_UNKNOWN');
  assert.equal(err.name, 'McpError');
  assert.deepEqual(err.details, { accesskey: 'abc' });
  assert.notEqual(err.details, details, 'the details object is copied');
});

test('toToolError returns an isError tool result', () => {
  const fromCode = toToolError(new McpError('DEVICE_OFFLINE', 'x'));
  assert.equal(fromCode.isError, true);
  assert.equal(fromCode.content[0]!.type, 'text');
  assert.match(fromCode.content[0]!.text, /^DEVICE_OFFLINE: /);

  const fromOther = toToolError(new Error('disk full'));
  assert.equal(fromOther.isError, true);
  assert.match(fromOther.content[0]!.text, /^SERVER: Unexpected error \(disk full\)/);
  assert.match((toToolError('plain string').content[0] as { text: string }).text, /^SERVER: Unexpected error \(plain string\)/);
});

test('only NETWORK and TIMEOUT are transient', () => {
  for (const code of ['NETWORK', 'TIMEOUT'] as ErrorCode[]) assert.equal(isTransient(new McpError(code, 'x')), true, code);
  for (const code of ERROR_CODES.filter((c) => c !== 'NETWORK' && c !== 'TIMEOUT') as ErrorCode[]) {
    assert.equal(isTransient(new McpError(code, 'x')), false, code);
  }
  assert.equal(isTransient(new Error('x')), false);
  assert.equal(isTransient(undefined), false);
});
