import { isProRequest } from '../utils/proAuth'

describe('isProRequest', () => {
  const ORIGINAL_SECRET = process.env.LLAMA_PRO_API2_SECRET_KEY
  const ORIGINAL_SUBPATH = process.env.API2_SUBPATH

  afterEach(() => {
    if (ORIGINAL_SECRET === undefined) delete process.env.LLAMA_PRO_API2_SECRET_KEY
    else process.env.LLAMA_PRO_API2_SECRET_KEY = ORIGINAL_SECRET
    if (ORIGINAL_SUBPATH === undefined) delete process.env.API2_SUBPATH
    else process.env.API2_SUBPATH = ORIGINAL_SUBPATH
  })

  // --- Bug-class tests: these FAIL against the current code, PASS after fix ---

  test('rejects subpath-as-key when LLAMA_PRO_API2_SECRET_KEY is unset (the #11956 bypass)', () => {
    delete process.env.LLAMA_PRO_API2_SECRET_KEY
    process.env.API2_SUBPATH = 'super-secret-llama-prefix'
    expect(isProRequest({
      headers: { 'x-llama-pro-key': 'super-secret-llama-prefix' },
      query: {},
    })).toBe(false)
  })

  test('rejects requests with no header when both env vars unset (auto-pass bypass)', () => {
    delete process.env.LLAMA_PRO_API2_SECRET_KEY
    delete process.env.API2_SUBPATH
    expect(isProRequest({ headers: {}, query: {} })).toBe(false)
  })

  test('rejects header-array value (HyperExpress repeat-header)', () => {
    process.env.LLAMA_PRO_API2_SECRET_KEY = 'real-secret'
    expect(isProRequest({
      headers: { 'x-llama-pro-key': ['real-secret', 'real-secret'] },
      query: {},
    })).toBe(false)
  })

  // --- Behavior preservation: these PASS in both buggy and fixed code ---

  test('accepts valid header secret', () => {
    process.env.LLAMA_PRO_API2_SECRET_KEY = 'real-secret-9f3a2b'
    expect(isProRequest({
      headers: { 'x-llama-pro-key': 'real-secret-9f3a2b' },
      query: {},
    })).toBe(true)
  })

  test('accepts valid query-string secret', () => {
    process.env.LLAMA_PRO_API2_SECRET_KEY = 'real-secret-9f3a2b'
    expect(isProRequest({
      headers: {},
      query: { 'x-llama-pro-key': 'real-secret-9f3a2b' },
    })).toBe(true)
  })

  test('rejects wrong secret', () => {
    process.env.LLAMA_PRO_API2_SECRET_KEY = 'real-secret-9f3a2b'
    expect(isProRequest({
      headers: { 'x-llama-pro-key': 'wrong-value' },
      query: {},
    })).toBe(false)
  })

  test('rejects when env set but no header sent', () => {
    process.env.LLAMA_PRO_API2_SECRET_KEY = 'real-secret-9f3a2b'
    expect(isProRequest({ headers: {}, query: {} })).toBe(false)
  })

  // --- Defense-in-depth tests for the fix ---

  test('does not throw on length-mismatched secret (timingSafeEqual edge)', () => {
    process.env.LLAMA_PRO_API2_SECRET_KEY = 'a'.repeat(32)
    expect(() => isProRequest({
      headers: { 'x-llama-pro-key': 'short' },
      query: {},
    })).not.toThrow()
    expect(isProRequest({
      headers: { 'x-llama-pro-key': 'short' },
      query: {},
    })).toBe(false)
  })

  test('rejects empty-string header', () => {
    process.env.LLAMA_PRO_API2_SECRET_KEY = 'real-secret'
    expect(isProRequest({
      headers: { 'x-llama-pro-key': '' },
      query: {},
    })).toBe(false)
  })

  test('handles unicode secrets correctly', () => {
    process.env.LLAMA_PRO_API2_SECRET_KEY = 'café-secret'
    expect(isProRequest({
      headers: { 'x-llama-pro-key': 'café-secret' },
      query: {},
    })).toBe(true)
    expect(isProRequest({
      headers: { 'x-llama-pro-key': 'cafe-secret' },
      query: {},
    })).toBe(false)
  })
})

// ---------------------------------------------------------------------------
// Regression-boundary PoC: re-implement the pre-fix middleware inline and prove
// it accepts payloads that the post-fix isProRequest rejects. This is the
// mechanical proof that the fix changes behavior on exactly the bypass inputs -
// no live target required, runs offline.
//
// Source: commit 658a3f73a (pre-e9a4f94bc "fix pro-api check"), defi/src/api2/index.ts
//
//   const PRO_SECRET_KEY = process.env.LLAMA_PRO_API2_SECRET_KEY ?? process.env.API2_SUBPATH
//   req.isProRequest = req.headers['x-llama-pro-key'] === PRO_SECRET_KEY
//                   || req.query['x-llama-pro-key']  === PRO_SECRET_KEY
// ---------------------------------------------------------------------------

function isProRequest_PREFIX(
  req: any,
  env: { LLAMA_PRO_API2_SECRET_KEY?: string; API2_SUBPATH?: string },
): boolean {
  const PRO_SECRET_KEY = env.LLAMA_PRO_API2_SECRET_KEY ?? env.API2_SUBPATH
  return req.headers['x-llama-pro-key'] === PRO_SECRET_KEY
      || req.query['x-llama-pro-key']  === PRO_SECRET_KEY
}

describe('regression boundary: pre-fix accepts what post-fix rejects', () => {
  const ORIGINAL_SECRET = process.env.LLAMA_PRO_API2_SECRET_KEY
  const ORIGINAL_SUBPATH = process.env.API2_SUBPATH

  afterEach(() => {
    if (ORIGINAL_SECRET === undefined) delete process.env.LLAMA_PRO_API2_SECRET_KEY
    else process.env.LLAMA_PRO_API2_SECRET_KEY = ORIGINAL_SECRET
    if (ORIGINAL_SUBPATH === undefined) delete process.env.API2_SUBPATH
    else process.env.API2_SUBPATH = ORIGINAL_SUBPATH
  })

  test('#11956 subpath-as-key: pre-fix ACCEPTS, post-fix REJECTS', () => {
    const req = { headers: { 'x-llama-pro-key': 'foobar' }, query: {} }

    // Pre-fix: PRO_SECRET_KEY falls through to API2_SUBPATH ('foobar'),
    // attacker sends the routing token as the header -> bypass.
    expect(isProRequest_PREFIX(req, { API2_SUBPATH: 'foobar' })).toBe(true)

    // Post-fix: no LLAMA_PRO_API2_SECRET_KEY -> hard reject.
    delete process.env.LLAMA_PRO_API2_SECRET_KEY
    process.env.API2_SUBPATH = 'foobar'
    expect(isProRequest(req)).toBe(false)
  })

  test('auto-pass: pre-fix ACCEPTS no-header request, post-fix REJECTS', () => {
    const req = { headers: {}, query: {} }

    // Pre-fix: both env vars unset -> PRO_SECRET_KEY = undefined.
    // req.headers['x-llama-pro-key'] is also undefined -> undefined === undefined -> true.
    expect(isProRequest_PREFIX(req, {})).toBe(true)

    // Post-fix: !secret short-circuits to false before any compare runs.
    delete process.env.LLAMA_PRO_API2_SECRET_KEY
    delete process.env.API2_SUBPATH
    expect(isProRequest(req)).toBe(false)
  })

  test('auto-pass via query: pre-fix ACCEPTS undefined-vs-undefined query, post-fix REJECTS', () => {
    // Same auto-pass class, but via the query-string code path.
    const req = { headers: {}, query: {} }
    expect(isProRequest_PREFIX(req, {})).toBe(true)

    delete process.env.LLAMA_PRO_API2_SECRET_KEY
    delete process.env.API2_SUBPATH
    expect(isProRequest(req)).toBe(false)
  })

  test('subpath-as-key via query string: pre-fix ACCEPTS, post-fix REJECTS', () => {
    const req = { headers: {}, query: { 'x-llama-pro-key': 'foobar' } }

    expect(isProRequest_PREFIX(req, { API2_SUBPATH: 'foobar' })).toBe(true)

    delete process.env.LLAMA_PRO_API2_SECRET_KEY
    process.env.API2_SUBPATH = 'foobar'
    expect(isProRequest(req)).toBe(false)
  })

  test('behavior preservation: real secret accepted by both pre-fix and post-fix', () => {
    // Sanity check - the fix does not break the legitimate happy path. With a
    // real secret set, both implementations return true on the matching header.
    const req = { headers: { 'x-llama-pro-key': 'real-secret-9f3a2b' }, query: {} }

    expect(isProRequest_PREFIX(req, {
      LLAMA_PRO_API2_SECRET_KEY: 'real-secret-9f3a2b',
      API2_SUBPATH: 'foobar',
    })).toBe(true)

    process.env.LLAMA_PRO_API2_SECRET_KEY = 'real-secret-9f3a2b'
    process.env.API2_SUBPATH = 'foobar'
    expect(isProRequest(req)).toBe(true)
  })
})

// Live POC tests have moved to ./proAuth.live.test.ts and are opt-in only
// (set RUN_LIVE_POC=1 to enable). They were split out so the default
// `npx jest` run never sends requests to external HTTP endpoints.
