// Pro-tier authentication helpers. Extracted from api2/index.ts so the
// auth logic can be unit-tested directly (the original was an anonymous
// function inside webserver.use(...)).
//
// Required environment variable:
//   LLAMA_PRO_API2_SECRET_KEY — the pro-tier shared secret. If unset,
//   isProRequest() returns false for every request (fail-closed). There
//   is no fallback to API2_SUBPATH or any other env var; see #11956 for
//   the bug class this prevents.
//
// Caller protocol:
//   Pro clients send the secret as the `x-llama-pro-key` HTTP header,
//   or as the `x-llama-pro-key` query-string parameter. Both are accepted.
//
// Compare semantics:
//   - Constant-time via crypto.timingSafeEqual (no first-byte timing oracle)
//   - Header-array values rejected (typeof !== 'string')
//   - Empty-string header rejected
//   - Length-mismatched header rejected before timingSafeEqual to avoid throw
//
// Tests: defi/src/api2/tests/proAuth.test.ts (offline) and
//        defi/src/api2/tests/proAuth.live.test.ts (opt-in via RUN_LIVE_POC=1).

import { timingSafeEqual } from "crypto";

const utf8 = new TextEncoder()

// Constant-time string comparison to avoid timing oracles on the pro secret.
// Length leak (early-return on length mismatch) is acceptable: secret length
// is operator-controlled via env var, not attacker-controlled.
export function constantTimeEqual(a: string, b: string): boolean {
  const ab = utf8.encode(a)
  const bb = utf8.encode(b)
  if (ab.length !== bb.length) return false
  return timingSafeEqual(ab, bb)
}

export function isProRequest(req: any, secret: string | undefined = process.env.LLAMA_PRO_API2_SECRET_KEY): boolean {
  if (!secret) return false
  const raw = req?.headers?.['x-llama-pro-key'] ?? req?.query?.['x-llama-pro-key']
  if (typeof raw !== 'string' || raw.length === 0) return false
  return constantTimeEqual(raw, secret)
}
