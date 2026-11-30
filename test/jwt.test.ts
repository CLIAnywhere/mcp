import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TOKEN_RENEW_LEAD_MS, decodeJwtPayload, isJwtExpired, jwtExpiry, renewDelayMs } from '../dist/jwt.js';
import { FAR_FUTURE, shapedToken } from './helpers/fakeGlobalserver.js';

const b64url = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');

test('jwtExpiry reads exp from an HS256-shaped token', () => {
  assert.equal(jwtExpiry(shapedToken(1_900_000_000, { plan: 'pro' })), 1_900_000_000);
  assert.deepEqual(decodeJwtPayload(shapedToken(5, { a: 1 })), { user_id: 7, plan: 'plus', exp: 5, a: 1 });
  // jose pads base64url segments; that must be accepted too.
  assert.equal(jwtExpiry(`${b64url({ alg: 'HS256' })}.${b64url({ exp: 7 })}.c2ln`), 7);
});

test('tokens without a usable exp yield null and never throw', () => {
  for (const bad of ['', 'abc', 'a.b', 'a.b.c.d', '!!!.e30.c2ln', `${b64url({})}.bm90IGpzb24.c2ln`, `${b64url({ exp: 'soon' })}.e30.c2ln`, `${b64url({ exp: 0 })}.e30.c2ln`]) {
    assert.equal(jwtExpiry(bad), null, bad);
  }
  assert.equal(decodeJwtPayload('a.b.c'), null);
});

test('isJwtExpired', () => {
  const now = 1_700_000_000_000;
  assert.equal(isJwtExpired(null, now), false, 'no exp means not expired by this check');
  assert.equal(isJwtExpired(1_700_000_000, now), true, 'exp equals now');
  assert.equal(isJwtExpired(1_700_000_001, now), false);
  assert.equal(isJwtExpired(1_699_999_999, now), true);
});

test('renewDelayMs renews 12 hours before expiry', () => {
  assert.equal(TOKEN_RENEW_LEAD_MS, 12 * 60 * 60 * 1000);
  const now = 1_700_000_000_000;
  const day = 86_400_000;
  // A fresh 7-day token: wait 6.5 days (expiry minus the 12-hour lead).
  assert.equal(renewDelayMs((now + 7 * day) / 1000, now), 6.5 * day);
  // Just inside the window: the full remaining time until exp - 12h.
  assert.equal(renewDelayMs((now + 12 * 3600_000 + 60_000) / 1000, now), 60_000);
});

test('renewDelayMs never returns a negative delay', () => {
  const now = 1_700_000_000_000;
  assert.equal(renewDelayMs((now + 3600_000) / 1000, now), 0, 'already inside the window');
  assert.equal(renewDelayMs((now - 1000) / 1000, now), 0, 'already expired');
  assert.equal(renewDelayMs(FAR_FUTURE, now), (FAR_FUTURE - now / 1000) * 1000 - TOKEN_RENEW_LEAD_MS);
});

test('renewDelayMs is null without an exp claim', () => {
  assert.equal(renewDelayMs(null, Date.now()), null);
});
