import { type Request, type Response } from 'express'

/**
 * A route-handler factory under `routes/` (Juice Shop's `routes/search.ts` shape: `export function
 * searchProducts () { return (req, res) => {...} }`, registered as `utils.asyncHandler(searchProducts())`
 * or called bare). This is a REAL handler and must be bound as one, not treated as middleware, even
 * though it is invoked as a call expression.
 */
export function getWidgets () {
  return (req: Request, res: Response) => {
    res.json({ widgets: [] })
  }
}
