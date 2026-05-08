// Live POC: confirm the deployed api2 server actually rejects every bypass
// vector that the unit tests in proAuth.test.ts cover.
//
// OPT-IN ONLY. These tests hit an external HTTP endpoint and are skipped
// by default. To run:
//
//   RUN_LIVE_POC=1 npx jest src/api2/tests/proAuth.live.test.ts
//
// Override target (default https://api.llama.fi):
//
//   RUN_LIVE_POC=1 LIVE_POC_BASE_URL=https://api2.llama.fi \
//     npx jest src/api2/tests/proAuth.live.test.ts
//
// External contributors: do NOT point LIVE_POC_BASE_URL at DefiLlama's
// production hosts without explicit maintainer authorization on issue
// #11956. The default https://api.llama.fi is the public free tier; the
// requests below send wrong / junk credentials and assert rejection
// (HTTP 402), they do not attempt actual exploitation.

if (process.env.RUN_LIVE_POC === '1') {
  const LIVE_BASE_URL = process.env.LIVE_POC_BASE_URL ?? 'https://api.llama.fi'
  const LIVE_PRO_PATH = '/v2/metrics/financial-statement/protocol/aave-v3'
  const LIVE_FREE_PATH = '/protocols'
  const LIVE_TIMEOUT_MS = 15_000
  const PRO_REJECT_BODY_HINT = 'Upgrade to the paid API plan'

  const liveFetch = async (path: string, init: RequestInit = {}): Promise<{ status: number; body: string }> => {
    const ctl = new AbortController()
    const t = setTimeout(() => ctl.abort(), LIVE_TIMEOUT_MS)
    try {
      const resp = await fetch(LIVE_BASE_URL + path, { ...init, signal: ctl.signal })
      const body = await resp.text()
      return { status: resp.status, body }
    } finally {
      clearTimeout(t)
    }
  }

  const liveReachable = async (): Promise<boolean> => {
    try {
      const { status } = await liveFetch(LIVE_PRO_PATH)
      // 402 (deployed + auth-gated) or 200 (free fallback) both prove reachability.
      return status === 402 || status === 200
    } catch {
      return false
    }
  }

  let LIVE_OK = false
  beforeAll(async () => { LIVE_OK = await liveReachable() }, LIVE_TIMEOUT_MS + 5_000)

  // LIVE_OK is resolved in beforeAll, but `describe` bodies execute at
  // collection time - so gate per-test via a runtime guard instead of describe.skip.
  const liveTest = (name: string, fn: () => Promise<void>, timeout = LIVE_TIMEOUT_MS + 5_000) =>
    test(name, async () => {
      if (!LIVE_OK) {
        // eslint-disable-next-line no-console
        console.warn(`[live POC] skipping "${name}" - ${LIVE_BASE_URL} unreachable`)
        return
      }
      await fn()
    }, timeout)

  describe(`live POC against ${LIVE_BASE_URL}`, () => {
    liveTest('pro-gated route: no key -> 402 + upgrade body', async () => {
      const { status, body } = await liveFetch(LIVE_PRO_PATH)
      expect(status).toBe(402)
      expect(body).toContain(PRO_REJECT_BODY_HINT)
    })

    liveTest('pro-gated route: empty x-llama-pro-key header -> 402', async () => {
      const { status, body } = await liveFetch(LIVE_PRO_PATH, {
        headers: { 'x-llama-pro-key': '' },
      })
      expect(status).toBe(402)
      expect(body).toContain(PRO_REJECT_BODY_HINT)
    })

    liveTest('pro-gated route: arbitrary wrong key -> 402', async () => {
      const { status, body } = await liveFetch(LIVE_PRO_PATH, {
        headers: { 'x-llama-pro-key': 'definitely-not-the-real-key' },
      })
      expect(status).toBe(402)
      expect(body).toContain(PRO_REJECT_BODY_HINT)
    })

    // The #11956 bypass: pre-fix, isProRequest fell back to API2_SUBPATH so any
    // attacker who guessed the URL prefix bypassed auth. Today every guess MUST
    // 402, regardless of whether it happens to match the operator's subpath.
    // Keeping the guess set small (3) — the assertion is the same for any
    // single guess, the loop just demonstrates the pattern is rejected.
    liveTest('pro-gated route: subpath-shaped key guesses -> 402 (#11956)', async () => {
      const guesses = ['pro', 'api2', 'llama']
      for (const g of guesses) {
        const { status, body } = await liveFetch(LIVE_PRO_PATH, { headers: { 'x-llama-pro-key': g } })
        expect({ guess: g, status }).toEqual({ guess: g, status: 402 })
        expect(body).toContain(PRO_REJECT_BODY_HINT)
      }
    }, LIVE_TIMEOUT_MS * 2)

    liveTest('pro-gated route: repeated header (HyperExpress array) -> 402', async () => {
      // node fetch joins repeated headers with ", ". HyperExpress historically
      // exposes them as an array - the pre-fix code did `secret === arr` which
      // could pass when both arr items were the secret. Either way, the merged
      // string is not the secret, so 402 is the only acceptable outcome.
      const { status, body } = await liveFetch(LIVE_PRO_PATH, {
        headers: [
          ['x-llama-pro-key', 'a'],
          ['x-llama-pro-key', 'b'],
        ] as any,
      })
      expect(status).toBe(402)
      expect(body).toContain(PRO_REJECT_BODY_HINT)
    })

    liveTest('pro-gated route: wrong key in query string -> 402', async () => {
      const { status, body } = await liveFetch(`${LIVE_PRO_PATH}?x-llama-pro-key=wrong`)
      expect(status).toBe(402)
      expect(body).toContain(PRO_REJECT_BODY_HINT)
    })

    // Regression: ensure the auth middleware never blocks free routes, even
    // when the caller sends a junk pro key.
    liveTest('free route still 200 even with junk pro key (regression)', async () => {
      const { status } = await liveFetch(LIVE_FREE_PATH, {
        headers: { 'x-llama-pro-key': 'junk' },
      })
      expect(status).toBe(200)
    })
  })
} else {
  // Register a placeholder so the file isn't treated as empty by jest.
  describe('live POC (opt-in)', () => {
    test.skip('set RUN_LIVE_POC=1 to enable live tests against external API', () => {})
  })
}
