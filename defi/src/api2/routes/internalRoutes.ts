
import { timingSafeEqual } from "crypto";
import { log } from "@defillama/sdk";
import { deleteFromPGCache, readFromPGCache, } from "../cache/file-cache";
import * as HyperExpress from "hyper-express";
import { errorResponse } from "./utils";
import { clearDimensionsCacheV2 } from "../utils/dimensionsUtils";

export class PathError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'PathError'
  }
}

const MAX_CACHE_KEY_LENGTH = 1024

// Reject empty keys, absolute paths, and `..` traversal segments before passing
// the raw debug-pg suffix to file-cache helpers. Returns a slash-prefixed key
// for compatibility with `deleteFromPGCache`'s existing `key.split('/')` logic.
export function safeCacheKey(raw: string | undefined): string {
  if (!raw) throw new PathError('empty cache key')
  const stripped = raw.replace(/^\/+/, '')
  if (!stripped) throw new PathError('empty cache key')
  if (stripped.length > MAX_CACHE_KEY_LENGTH) throw new PathError('cache key too long')
  if (stripped.includes('\0')) throw new PathError('invalid cache key')
  if (/^[a-zA-Z]:[\\/]/.test(stripped) || stripped.startsWith('\\')) throw new PathError('absolute path not allowed')
  const segments = stripped.split('/')
  for (const seg of segments) {
    if (seg === '' || seg === '..' || seg === '.') throw new PathError('unsafe path segment')
  }
  return '/' + stripped
}

// Constant-time string comparison to avoid timing oracles on the internal secret.
// Length leak (early-return on length mismatch) is acceptable: secret length is
// operator-controlled via env var, not attacker-controlled.
const utf8 = new TextEncoder()
export function constantTimeEqual(a: string, b: string): boolean {
  const ab = utf8.encode(a)
  const bb = utf8.encode(b)
  if (ab.length !== bb.length) return false
  return timingSafeEqual(ab, bb)
}

export function setInternalRoutes(router: HyperExpress.Router, _routerBasePath: string) {

  router.get('/debug-pg/*', debugHandler)
  router.delete('/debug-pg/*', debugHandler)

  async function debugHandler(req: any, res: any) {
    const fullPath = req.path;
    // Slice on the FIRST occurrence of the route marker so cache keys that
    // happen to contain the substring "debug-pg" are not truncated.
    const marker = '/debug-pg'
    const idx = fullPath.indexOf(marker)
    const routerPath = idx >= 0 ? fullPath.slice(idx + marker.length) : undefined
    const rawSecret = req.headers['x-internal-secret'] ?? req.query['x-internal-secret']
    const secretKey = typeof rawSecret === 'string' ? rawSecret : undefined

    const internalSecret = process.env.LLAMA_INTERNAL_ROUTE_KEY
    if (!internalSecret) {
      log('debug-pg disabled - LLAMA_INTERNAL_ROUTE_KEY unset', { ip: req.ip, path: fullPath, method: req.method })
      return errorResponse(res, 'Internal route disabled', { statusCode: 503 })
    }
    if (!secretKey || !constantTimeEqual(secretKey, internalSecret)) {
      log('debug-pg auth fail', { ip: req.ip, path: fullPath, method: req.method })
      return errorResponse(res, 'Unauthorized', { statusCode: 401 })
    }

    try {
      switch (req.method) {
        case 'GET': {
          const key = safeCacheKey(routerPath)
          const data = await readFromPGCache(key)
          if (data === null || data === undefined) return errorResponse(res, 'Not found', { statusCode: 404 })
          return res.json(data)
        }
        case 'DELETE':
          if (routerPath === '/clear-dimensions-cache') {
            await clearDimensionsCacheV2()
          } else {
            const key = safeCacheKey(routerPath)
            await deleteFromPGCache(key)
          }
          return res.json({ success: true })
        default:
          return errorResponse(res, 'Unsupported method', { statusCode: 405 })
      }
    } catch (e) {
      if (e instanceof PathError) return errorResponse(res, e.message, { statusCode: 400 })
      log('debug-pg unexpected error', { message: (e as any)?.message, path: fullPath })
      return errorResponse(res, 'Internal server error', { statusCode: 500 })
    }
  }
}
