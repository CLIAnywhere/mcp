// jwt.ts — reading the expiry out of the account JWT.
//
// The token is only ever *parsed* here, never trusted for authorization: the
// relay and globalserver verify the signature. Parsing the exp locally lets us
// avoid touching the relay with an already-expired token (the relay counts a
// bad JWT as a malicious attempt from the user's IP).

/** How long before expiry the token is renewed. */
export const TOKEN_RENEW_LEAD_MS = 12 * 60 * 60 * 1000;

function decodeSegment(segment: string): unknown {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
  const buf = Buffer.from(padded, 'base64');
  return JSON.parse(buf.toString('utf8')) as unknown;
}

/** Decodes the JWT payload without verifying the signature. Returns null if it is not a JWT. */
export function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const payload = decodeSegment(parts[1]!);
    return payload !== null && typeof payload === 'object' ? (payload as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** exp claim in unix seconds, or null when the token has no usable exp. */
export function jwtExpiry(token: string): number | null {
  const payload = decodeJwtPayload(token);
  const exp = payload?.['exp'];
  return typeof exp === 'number' && Number.isFinite(exp) && exp > 0 ? exp : null;
}

/** True when the token is expired at `nowMs`. A token without exp is not considered expired. */
export function isJwtExpired(expSeconds: number | null, nowMs: number): boolean {
  return expSeconds !== null && nowMs >= expSeconds * 1000;
}

/**
 * Milliseconds to wait before renewing, so that /api/me is called once within
 * the last 12 hours of validity. Returns null when the token has no exp.
 * The result is never negative: a token already inside the renewal window is
 * renewed immediately.
 */
export function renewDelayMs(expSeconds: number | null, nowMs: number): number | null {
  if (expSeconds === null) return null;
  const target = expSeconds * 1000 - TOKEN_RENEW_LEAD_MS - nowMs;
  return Math.max(0, target);
}
