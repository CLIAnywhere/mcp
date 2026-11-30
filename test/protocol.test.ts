import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_SEC_CODE,
  EXEC_DEFAULT_WAIT_MS,
  EXEC_MAX_WAIT_MS,
  MCP_INNER_MAX_BYTES,
  QUERY_DEFAULT_MAX_BYTES,
  QUERY_MAX_MAX_BYTES,
  QUERY_MAX_WAIT_MS,
  REPLY_GRACE_MS,
  MAX_SHELL_NAME_LENGTH,
  MCP_SHELLS,
  CID_PREFIX,
  b64,
  byteLength,
  encodeFrame,
  frameCid,
  isMcpReply,
  parseIncomingFrame,
  unb64,
} from '../dist/protocol.js';

test('limits match the wire protocol', () => {
  assert.equal(MCP_INNER_MAX_BYTES, 192 * 1024);
  assert.equal(DEFAULT_SEC_CODE, '000000');
  assert.equal(EXEC_DEFAULT_WAIT_MS, 5_000);
  assert.equal(EXEC_MAX_WAIT_MS, 60_000);
  assert.equal(QUERY_DEFAULT_MAX_BYTES, 32_768);
  assert.equal(QUERY_MAX_MAX_BYTES, 131_072);
  assert.equal(QUERY_MAX_WAIT_MS, 30_000);
  assert.equal(REPLY_GRACE_MS, 20_000);
  assert.equal(MAX_SHELL_NAME_LENGTH, 32);
  assert.equal(MCP_SHELLS, 'mcp_shells');
});

test('encodeFrame always puts the cid first, right before "type"', () => {
  const frame = encodeFrame('3f9a1c2b', { type: 'pake_start', sid: 'AAEC', pa: '04==' });
  assert.equal(frame, '{"cid":"3f9a1c2b","type":"pake_start","sid":"AAEC","pa":"04=="}');
  // An envelope: the relay matches `{"cid":"…","type":"enc_term"` without parsing.
  const env = encodeFrame('3f9a1c2b', { type: 'enc_term', seq: 3, data: 'abc' });
  assert.equal(env, '{"cid":"3f9a1c2b","type":"enc_term","seq":3,"data":"abc"}');
});

test('encodeFrame escapes quotes, backslashes and control characters in the payload', () => {
  const frame = encodeFrame('ab12', { type: 'x', cmd: 'echo "hi" \\ \n </script> wörld' });
  assert.ok(frame.startsWith('{"cid":"ab12","type":"x"'));
  assert.deepEqual(JSON.parse(frame), { cid: 'ab12', type: 'x', cmd: 'echo "hi" \\ \n </script> wörld' });
  // A cid that is not plain hex cannot break out of its string.
  const hostile = encodeFrame('a","type":"enc_term', { type: 'pake_start' });
  assert.equal(hostile, '{"cid":"a\\",\\"type\\":\\"enc_term","type":"pake_start"}');
  assert.deepEqual(JSON.parse(hostile), { cid: 'a","type":"enc_term', type: 'pake_start' });
  assert.ok(hostile.startsWith(CID_PREFIX));
});

test('frameCid returns the cid only when it is the first key', () => {
  assert.equal(frameCid('{"cid":"3f9a1c2b","type":"sec_ok"}'), '3f9a1c2b');
  assert.equal(frameCid('{"type":"sec_ok","cid":"3f9a1c2b"}'), null);
  assert.equal(frameCid('{"type":"login_ok"}'), null);
  assert.equal(frameCid('pong'), null);
  assert.equal(frameCid('{"cid":'), null);
  assert.equal(frameCid('{"cid":""}'), '');
});

test('parseIncomingFrame classifies keepalive, lane, control and junk', () => {
  assert.deepEqual(parseIncomingFrame('pong'), { kind: 'keepalive' });

  const lane = parseIncomingFrame('{"cid":"3f9a1c2b","type":"pake_reply","sid":"AAEC","pb":"04"}');
  assert.equal(lane.kind, 'lane');
  assert.equal(lane.kind === 'lane' && lane.type, 'pake_reply');
  assert.equal(lane.kind === 'lane' && (lane.message['sid'] as string), 'AAEC');

  const control = parseIncomingFrame('{"type":"peer_offline","role":"daemon"}');
  assert.deepEqual(control, { kind: 'control', type: 'peer_offline', message: { type: 'peer_offline', role: 'daemon' } });

  assert.equal(parseIncomingFrame('{"type":"enc_term","seq":1,"data":"x"}').kind, 'control'); // enc_term without cid is not ours
  for (const junk of ['ping', 'not json', '', '[]', 'null', '"str"', '123', '{}', '{"cid":"x"}', '{"seq":1}']) {
    assert.equal(parseIncomingFrame(junk).kind, 'unknown', JSON.stringify(junk));
  }
});

test('byteLength counts UTF-8 bytes, not characters', () => {
  assert.equal(byteLength('abc'), 3);
  assert.equal(byteLength('€€'), 6);
  assert.equal(byteLength('🚀'), 4);
});

test('b64 / unb64 round trip', () => {
  const bytes = Uint8Array.from({ length: 65 }, (_, i) => (i * 37 + 11) & 0xff);
  assert.equal(b64(bytes), Buffer.from(bytes).toString('base64'));
  assert.deepEqual([...unb64(b64(bytes))], [...bytes]);
  assert.deepEqual([...unb64('AAEC')], [0, 1, 2]);
});

test('isMcpReply accepts only well-formed mcp_reply messages', () => {
  assert.equal(isMcpReply({ type: 'mcp_reply', rid: 1, ok: true, op: 'list' }), true);
  // The op=shells reply of an mcp_shells request.
  assert.equal(isMcpReply({ type: 'mcp_reply', rid: 7, ok: true, op: 'shells', default: 'cmd', shells: [{ name: 'cmd', default: true }] }), true);
  assert.equal(isMcpReply({ type: 'mcp_reply', rid: 1, ok: false, code: 'NOT_FOUND' }), true);
  assert.equal(isMcpReply({ type: 'mcp_reply', rid: 1.5, ok: true }), false);
  assert.equal(isMcpReply({ type: 'mcp_reply', rid: '1', ok: true }), false);
  // The daemon omits a false "ok" (Go omitempty): that is a failed reply, not a non-reply.
  assert.equal(isMcpReply({ type: 'mcp_reply', rid: 1, code: 'NOT_FOUND' }), true);
  assert.equal(isMcpReply({ type: 'mcp_reply', rid: 1, ok: 'yes' }), false);
  assert.equal(isMcpReply({ type: 'output', rid: 1, ok: true }), false);
  assert.equal(isMcpReply(null), false);
});
