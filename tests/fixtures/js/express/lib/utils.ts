import { type Request, type Response, type NextFunction } from 'express'

/**
 * A `lib/`-housed wrapper (Juice Shop's `utils.asyncHandler`) that takes the REAL handler and returns a
 * wrapped one. Calling this alone resolves under `lib/`, so by directory it looks like middleware -- but
 * its sole argument is itself a call to a routes/ factory, which the indexer must unwrap to find the
 * real handler.
 */
export function asyncHandler (fn: (req: Request, res: Response, next: NextFunction) => Promise<void>) {
  return (req: Request, res: Response, next: NextFunction) => {
    fn(req, res, next).catch(next)
  }
}
