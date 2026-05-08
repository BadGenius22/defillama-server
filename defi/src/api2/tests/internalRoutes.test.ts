jest.mock('@defillama/sdk', () => ({
  log: jest.fn(),
}))
jest.mock('../cache/file-cache', () => ({
  deleteFromPGCache: jest.fn().mockResolvedValue(undefined),
  readFromPGCache: jest.fn().mockResolvedValue(null),
}))
jest.mock('../utils/dimensionsUtils', () => ({
  clearDimensionsCacheV2: jest.fn().mockResolvedValue(undefined),
}))

import { log } from '@defillama/sdk'
import { deleteFromPGCache, readFromPGCache } from '../cache/file-cache'
import { clearDimensionsCacheV2 } from '../utils/dimensionsUtils'
import { safeCacheKey, PathError, setInternalRoutes, constantTimeEqual } from '../routes/internalRoutes'

const mockedLog = log as jest.MockedFunction<typeof log>
const mockedDelete = deleteFromPGCache as jest.MockedFunction<typeof deleteFromPGCache>
const mockedRead = readFromPGCache as jest.MockedFunction<typeof readFromPGCache>
const mockedClearDim = clearDimensionsCacheV2 as jest.MockedFunction<typeof clearDimensionsCacheV2>

function makeRes() {
  const res: any = {
    statusCode: 200,
    body: undefined,
    status(code: number) { this.statusCode = code; return this },
    json(payload: any) { this.body = payload; return this },
    send(payload: any) { this.body = payload; return this },
  }
  return res
}

function captureHandlers() {
  const handlers: Record<string, any> = {}
  const router: any = {
    get: (p: string, h: any) => { handlers[`GET ${p}`] = h },
    delete: (p: string, h: any) => { handlers[`DELETE ${p}`] = h },
  }
  setInternalRoutes(router, '')
  return handlers
}

describe('safeCacheKey', () => {
  test('rejects empty input', () => {
    expect(() => safeCacheKey('')).toThrow(PathError)
    expect(() => safeCacheKey('/')).toThrow(PathError)
    expect(() => safeCacheKey(undefined)).toThrow(PathError)
  })

  test('rejects traversal segments', () => {
    expect(() => safeCacheKey('/foo/../bar')).toThrow(PathError)
    expect(() => safeCacheKey('/..')).toThrow(PathError)
    expect(() => safeCacheKey('/./foo')).toThrow(PathError)
  })

  test('rejects empty inner segments', () => {
    expect(() => safeCacheKey('/foo//bar')).toThrow(PathError)
  })

  test('rejects null bytes and windows-style absolute paths', () => {
    expect(() => safeCacheKey('/foo\0bar')).toThrow(PathError)
    expect(() => safeCacheKey('/C:/x')).toThrow(PathError)
    expect(() => safeCacheKey('\\foo')).toThrow(PathError)
  })

  test('accepts a normal key and normalizes leading slashes', () => {
    expect(safeCacheKey('/foo/bar')).toBe('/foo/bar')
    expect(safeCacheKey('///foo/bar')).toBe('/foo/bar')
    expect(safeCacheKey('foo/bar')).toBe('/foo/bar')
  })

  test('rejects keys exceeding 1024-char length cap', () => {
    expect(() => safeCacheKey('/' + 'a'.repeat(1025))).toThrow(PathError)
    expect(() => safeCacheKey('/' + 'a'.repeat(1024))).not.toThrow()
  })
})

describe('constantTimeEqual', () => {
  test('returns true for equal strings', () => {
    expect(constantTimeEqual('abc', 'abc')).toBe(true)
    expect(constantTimeEqual('', '')).toBe(true)
  })

  test('returns false for different strings of same length', () => {
    expect(constantTimeEqual('abc', 'abd')).toBe(false)
  })

  test('returns false for different-length strings without throwing', () => {
    expect(constantTimeEqual('abc', 'abcdef')).toBe(false)
    expect(constantTimeEqual('', 'a')).toBe(false)
  })

  test('handles unicode safely', () => {
    expect(constantTimeEqual('café', 'café')).toBe(true)
    expect(constantTimeEqual('café', 'cafe')).toBe(false)
  })
})

describe('debug-pg auth and dispatch', () => {
  const ORIGINAL_KEY = process.env.LLAMA_INTERNAL_ROUTE_KEY

  beforeEach(() => {
    mockedDelete.mockClear()
    mockedRead.mockClear()
    mockedRead.mockResolvedValue(null)
    mockedClearDim.mockClear()
    mockedLog.mockClear()
  })

  afterAll(() => {
    if (ORIGINAL_KEY === undefined) delete process.env.LLAMA_INTERNAL_ROUTE_KEY
    else process.env.LLAMA_INTERNAL_ROUTE_KEY = ORIGINAL_KEY
  })

  test('returns 503 when LLAMA_INTERNAL_ROUTE_KEY is unset', async () => {
    delete process.env.LLAMA_INTERNAL_ROUTE_KEY
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo',
      headers: { 'x-internal-secret': 'anything' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(503)
    expect(mockedDelete).not.toHaveBeenCalled()
  })

  test('returns 401 when secret is missing', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo',
      headers: {},
      query: {},
    }, res)
    expect(res.statusCode).toBe(401)
    expect(mockedDelete).not.toHaveBeenCalled()
  })

  test('returns 401 when secret is wrong', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo',
      headers: { 'x-internal-secret': 'wrong' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(401)
    expect(mockedDelete).not.toHaveBeenCalled()
  })

  test('returns 400 for unsafe traversal path', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo/../etc',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(400)
    expect(mockedDelete).not.toHaveBeenCalled()
  })

  test('returns 400 for empty path', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(400)
    expect(mockedDelete).not.toHaveBeenCalled()
  })

  test('deletes cache entry on valid DELETE', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo/bar',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(200)
    expect(res.body).toEqual({ success: true })
    expect(mockedDelete).toHaveBeenCalledWith('/foo/bar')
    expect(mockedClearDim).not.toHaveBeenCalled()
  })

  test('clear-dimensions-cache literal still works behind auth', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/clear-dimensions-cache',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(200)
    expect(res.body).toEqual({ success: true })
    expect(mockedClearDim).toHaveBeenCalledTimes(1)
    expect(mockedDelete).not.toHaveBeenCalled()
  })

  test('accepts secret via query string', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo',
      headers: {},
      query: { 'x-internal-secret': 'expected' },
    }, res)
    expect(res.statusCode).toBe(200)
    expect(mockedDelete).toHaveBeenCalledWith('/foo')
  })

  test('GET returns 200 with cached data on hit', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    mockedRead.mockResolvedValue({ id: 'foo', value: 42 })
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['GET /debug-pg/*']({
      method: 'GET',
      path: '/sub_internal/debug-pg/foo/bar',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(200)
    expect(res.body).toEqual({ id: 'foo', value: 42 })
    expect(mockedRead).toHaveBeenCalledWith('/foo/bar')
  })

  test('GET returns 404 when cache miss', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    mockedRead.mockResolvedValue(null)
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['GET /debug-pg/*']({
      method: 'GET',
      path: '/sub_internal/debug-pg/foo',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(404)
  })

  test('GET requires auth (401 without secret)', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['GET /debug-pg/*']({
      method: 'GET',
      path: '/sub_internal/debug-pg/foo',
      headers: {},
      query: {},
    }, res)
    expect(res.statusCode).toBe(401)
    expect(mockedRead).not.toHaveBeenCalled()
  })

  test('GET rejects traversal path (400)', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['GET /debug-pg/*']({
      method: 'GET',
      path: '/sub_internal/debug-pg/foo/../etc',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(400)
    expect(mockedRead).not.toHaveBeenCalled()
  })

  test('PUT/POST still return 405', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'POST',
      path: '/sub_internal/debug-pg/foo',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(405)
  })

  test('returns 400 for path exceeding length cap', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/' + 'a'.repeat(2000),
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(400)
    expect(mockedDelete).not.toHaveBeenCalled()
  })

  test('rejects header-array secret (HyperExpress repeat-header edge case)', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo',
      headers: { 'x-internal-secret': ['expected', 'expected'] },
      query: {},
    }, res)
    expect(res.statusCode).toBe(401)
    expect(mockedDelete).not.toHaveBeenCalled()
  })

  test('emits structured log on auth failure with request fingerprint', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo',
      headers: { 'x-internal-secret': 'wrong' },
      query: {},
      ip: '203.0.113.7',
    }, res)
    expect(res.statusCode).toBe(401)
    expect(mockedLog).toHaveBeenCalledWith(
      'debug-pg auth fail',
      expect.objectContaining({ ip: '203.0.113.7', path: '/sub_internal/debug-pg/foo', method: 'DELETE' })
    )
  })

  test('emits structured log on 503 with full request fingerprint', async () => {
    delete process.env.LLAMA_INTERNAL_ROUTE_KEY
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo',
      headers: { 'x-internal-secret': 'anything' },
      query: {},
      ip: '198.51.100.42',
    }, res)
    expect(res.statusCode).toBe(503)
    expect(mockedLog).toHaveBeenCalledWith(
      'debug-pg disabled - LLAMA_INTERNAL_ROUTE_KEY unset',
      expect.objectContaining({ ip: '198.51.100.42', path: '/sub_internal/debug-pg/foo', method: 'DELETE' })
    )
  })

  test('does not truncate keys containing the literal "debug-pg"', async () => {
    // Earlier impl used fullPath.split('debug-pg')[1], which silently dropped
    // any suffix after a second occurrence. indexOf+slice on the FIRST match
    // preserves the full key.
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo/debug-pg-cache/bar',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(200)
    expect(mockedDelete).toHaveBeenCalledWith('/foo/debug-pg-cache/bar')
  })

  test('does not log on successful request', async () => {
    process.env.LLAMA_INTERNAL_ROUTE_KEY = 'expected'
    const handlers = captureHandlers()
    const res = makeRes()
    await handlers['DELETE /debug-pg/*']({
      method: 'DELETE',
      path: '/sub_internal/debug-pg/foo',
      headers: { 'x-internal-secret': 'expected' },
      query: {},
    }, res)
    expect(res.statusCode).toBe(200)
    expect(mockedLog).not.toHaveBeenCalled()
  })
})
