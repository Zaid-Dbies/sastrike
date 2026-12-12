import { type Request, type Response, type NextFunction } from 'express'

/**
 * Guard-only middleware factory (Juice Shop's `lib/insecurity.ts` shape: `security.isAuthorized()`
 * registered directly as a route's only "handler" arg, guarding a route actually served elsewhere).
 * Lives under `lib/` and its name matches the middleware-name heuristic (`is...`), so a call to this
 * must never be bound as a route's handler.
 */
export function isAuthorized () {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.headers.authorization) {
      res.status(403).send('forbidden')
      return
    }
    next()
  }
}
