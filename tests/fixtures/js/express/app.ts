/**
 * Fixture Express (TypeScript) app for the tsapi sidecar tests. Not runnable / not real.
 * Six vulnerable routes (sql, shell, path/file_read, redirect, ssrf, deserialize) plus decoys using
 * the recognized sanitizers (parseInt, path.basename) and a guarded admin route.
 */
import express, { type Request, type Response } from 'express'
import fs from 'node:fs'
import path from 'node:path'
import { exec } from 'node:child_process'
import axios from 'axios'
import { isAuthenticated } from './auth'
import * as security from './lib/security'
import * as utils from './lib/utils'
import { getWidgets } from './routes/widgets'

declare const db: { query: (sql: string, ...rest: unknown[]) => void }

const app = express()

app.get('/users/:id', (req: Request, res: Response) => {
  // Vulnerable: template-literal SQL built from a route param.
  db.query(`SELECT * FROM users WHERE id = ${req.params.id}`, (err: Error, rows: unknown) => {
    res.json(rows)
  })
})

app.get('/users-safe/:id', (req: Request, res: Response) => {
  // Decoy: parameterized query (plain string literal, params passed separately).
  db.query('SELECT * FROM users WHERE id = ?', [req.params.id], (err: Error, rows: unknown) => {
    res.json(rows)
  })
})

app.post('/ping', (req: Request, res: Response) => {
  // Vulnerable: command built from request body, run through a shell.
  exec('ping -c 1 ' + req.body.host, (err: Error, stdout: string) => {
    res.send(stdout)
  })
})

app.get('/files/:name', (req: Request, res: Response) => {
  // Vulnerable: path built from a route param, then read directly.
  const target = path.join('/srv/uploads', req.params.name)
  fs.readFile(target, 'utf8', (err: Error, data: string) => {
    res.send(data)
  })
})

app.get('/files-safe/:name', (req: Request, res: Response) => {
  // Decoy: filename run through path.basename() before use.
  const safeName = path.basename(req.params.name)
  const target = path.join('/srv/uploads', safeName)
  fs.readFile(target, 'utf8', (err: Error, data: string) => {
    res.send(data)
  })
})

app.get('/go', (req: Request, res: Response) => {
  // Vulnerable: open redirect to an attacker-controlled `next` param.
  res.redirect(req.query.next as string)
})

app.get('/fetch', (req: Request, res: Response) => {
  // Vulnerable: SSRF -- outbound request to an attacker-controlled URL.
  axios.get(req.query.url as string).then((r) => res.json(r.data))
})

app.post('/import-data', (req: Request, res: Response) => {
  // Vulnerable: deserializing an attacker-controlled JSON string.
  const obj = JSON.parse(req.body.payload)
  res.json(obj)
})

app.get('/id-safe', (req: Request, res: Response) => {
  // Decoy: parseInt() sanitizes the query param before use.
  const id = parseInt(req.query.id as string, 10)
  db.query('SELECT * FROM users WHERE id = ?', [id], (err: Error, rows: unknown) => {
    res.json(rows)
  })
})

app.get('/admin/secret', isAuthenticated, (req: Request, res: Response) => {
  res.send('secret')
})

// Middleware-only registration (Juice Shop's `app.get('/api/Users', security.isAuthorized())` shape):
// the sole handler-position arg is a call resolving to lib/security.ts, whose name also matches the
// middleware heuristic ("is..."). Must NOT bind to a handler symbol -- this route is actually served
// elsewhere (e.g. by an auto-CRUD library), this registration only guards it.
app.get('/legacy-guarded', security.isAuthorized())

// Wrapped real handler (Juice Shop's `utils.asyncHandler(searchProducts())` shape): the outer call
// (`utils.asyncHandler`) resolves under lib/ and looks like middleware by directory, but its single
// argument is itself a call to a routes/ factory -- the real handler -- which must be unwrapped and
// bound instead.
app.get('/widgets', utils.asyncHandler(getWidgets()))

// Combination: a real guard (bound to middleware) plus a wrapped real handler (bound to handler_symbol_id).
app.get('/widgets-guarded', security.isAuthorized(), utils.asyncHandler(getWidgets()))

export default app
