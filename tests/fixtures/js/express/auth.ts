import { type Request, type Response, type NextFunction } from 'express'

export function isAuthenticated (req: Request, res: Response, next: NextFunction): void {
  if (req.headers.authorization) {
    next()
    return
  }
  res.status(401).send('unauthorized')
}
