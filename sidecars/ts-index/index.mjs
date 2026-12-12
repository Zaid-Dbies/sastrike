#!/usr/bin/env node
/**
 * Sastrike ts-index sidecar.
 *
 * Usage: node index.mjs --root <dir> --files <listfile> --out <jsonl> --patterns <patterns.json>
 *
 * Parses each listed file with the TypeScript compiler API (per-file `ts.createSourceFile` -- purely
 * syntactic, no type checker/program needed since every detector here is call-shape / member-shape
 * based, not type-based) and writes one JSON object per line to <out>:
 *   {t:"symbol", ...}  {t:"ref", ...}  {t:"taint", ...}  {t:"route", ...}  {t:"parse_failed", ...}
 *
 * `src/sastrike/engine/js/tsapi.py` reads this JSONL and converts it into contract models, computing
 * deterministic ids itself (this script never invents an id).
 */

import fs from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

// ------------------------------------------------------------------------------------------ argv
function parseArgs (argv) {
  const out = {}
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      out[argv[i].slice(2)] = argv[i + 1]
      i++
    }
  }
  return out
}

const args = parseArgs(process.argv.slice(2))
if (!args.root || !args.files || !args.out || !args.patterns) {
  console.error('usage: node index.mjs --root <dir> --files <listfile> --out <jsonl> --patterns <patterns.json>')
  process.exit(2)
}

const ROOT = path.resolve(args.root)
const patternsDoc = JSON.parse(fs.readFileSync(args.patterns, 'utf8'))
const fileList = fs.readFileSync(args.files, 'utf8').split('\n').map((s) => s.trim()).filter(Boolean)
const outStream = fs.createWriteStream(args.out, { flags: 'w' })

const MEMBER_SOURCES = patternsDoc.sources.filter((e) => e.shape === 'member')
const CALL_SOURCES = patternsDoc.sources.filter((e) => e.shape === 'call')
const PROP_SOURCES = patternsDoc.sources.filter((e) => e.shape === 'prop')
const CALL_SINKS = patternsDoc.sinks.filter((e) => e.shape === 'call')
const ASSIGN_SINKS = patternsDoc.sinks.filter((e) => e.shape === 'assign')
const JSX_SINKS = patternsDoc.sinks.filter((e) => e.shape === 'jsx_attr')
const CALL_SANITIZERS = patternsDoc.sanitizers.filter((e) => e.shape === 'call')
const CALL_GUARDS = patternsDoc.guards.filter((e) => e.shape === 'call')
const HTTP_METHODS = new Set(patternsDoc.http_methods)

// ------------------------------------------------------------------------------------------ helpers
function scriptKindFor (file) {
  if (file.endsWith('.tsx')) return ts.ScriptKind.TSX
  if (file.endsWith('.ts')) return ts.ScriptKind.TS
  if (file.endsWith('.jsx')) return ts.ScriptKind.JSX
  return ts.ScriptKind.JS
}

function calleeText (expr) {
  if (!expr) return null
  if (ts.isIdentifier(expr)) return expr.text
  if (expr.kind === ts.SyntaxKind.ThisKeyword) return 'this'
  if (ts.isPropertyAccessExpression(expr)) {
    const base = calleeText(expr.expression)
    return base ? `${base}.${expr.name.text}` : expr.name.text
  }
  if (ts.isCallExpression(expr) || ts.isNewExpression(expr)) return calleeText(expr.expression)
  if (ts.isParenthesizedExpression(expr) || ts.isNonNullExpression(expr) || ts.isAsExpression(expr)) {
    return calleeText(expr.expression)
  }
  return null
}

function matchDotted (name, pattern) {
  if (!name) return false
  if (!pattern.includes('.')) return name.split('.').pop() === pattern
  const nparts = name.split('.')
  const pparts = pattern.split('.')
  if (nparts.length < pparts.length) return false
  return pparts.every((p, i) => nparts[nparts.length - pparts.length + i] === p)
}

function isLiteralStringy (node) {
  return !!node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
}

function isFunctionLikeNode (node) {
  return !!node && (ts.isArrowFunction(node) || ts.isFunctionExpression(node))
}

function routeParamNames (p) {
  const names = []
  const re = /:([A-Za-z_][A-Za-z0-9_]*)/g
  let m
  while ((m = re.exec(p)) !== null) names.push(m[1])
  return names
}

function resolveModuleSpecifier (spec, fromRelPath) {
  if (!spec.startsWith('.')) return spec
  const fromDir = path.dirname(path.join(ROOT, fromRelPath))
  const base = path.resolve(fromDir, spec)
  const candidates = [
    base,
    `${base}.ts`, `${base}.tsx`, `${base}.js`, `${base}.jsx`,
    path.join(base, 'index.ts'), path.join(base, 'index.tsx'),
    path.join(base, 'index.js'), path.join(base, 'index.jsx'),
  ]
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isFile()) {
      return path.relative(ROOT, c).split(path.sep).join('/')
    }
  }
  return path.relative(ROOT, base).split(path.sep).join('/')
}

function argCheckPasses (check, args, argIndex) {
  const idx = argIndex || 0
  switch (check) {
    case 'none':
      return true
    case 'first_nonliteral':
      return args.length > idx && !isLiteralStringy(args[idx])
    case 'any_nonliteral':
      return args.slice(idx).some((a) => !isLiteralStringy(a))
    case 'shell_option':
      return args.some((a) => ts.isObjectLiteralExpression(a) && a.properties.some((p) =>
        ts.isPropertyAssignment(p) && p.name && p.name.getText().replace(/['"]/g, '') === 'shell' &&
        p.initializer && p.initializer.kind === ts.SyntaxKind.TrueKeyword))
    case 'not_function_first':
      return args.length > 0 && !isFunctionLikeNode(args[0])
    case 'template_or_concat_first': {
      if (!args.length) return false
      const a = args[0]
      if (ts.isTemplateExpression(a)) return true
      if (ts.isBinaryExpression(a) && a.operatorToken.kind === ts.SyntaxKind.PlusToken) return true
      return false
    }
    default:
      return true
  }
}

// ------------------------------------------------------------------------------------------ per-file state
class State {
  constructor (relPath, sourceText) {
    this.path = relPath
    this.lines = sourceText.split('\n')
    this.qualStack = [moduleQName(relPath)]
    this.containerStack = ['module']
    this.controllerPrefixStack = [null] // NestJS @Controller() prefix, if any, for the current class
    this.importAliases = new Map()
    this.routerVars = new Set()
    this.exportedNames = new Set()
    this.records = []
  }

  enclosing () {
    return this.qualStack[this.qualStack.length - 1]
  }
}

function moduleQName (relPath) {
  return relPath.replace(/\.(tsx|ts|jsx|js)$/, '').split('/').join('.')
}

function lineOf (sf, pos) {
  return sf.getLineAndCharacterOfPosition(pos).line + 1
}

function locOf (sf, node) {
  return { start: lineOf(sf, node.getStart(sf)), end: lineOf(sf, node.end) }
}

function snippetAt (state, lineNo) {
  const raw = state.lines[lineNo - 1] || ''
  return raw.trim().slice(0, 1000)
}

function safeText (node, sf) {
  try {
    return node.getText(sf)
  } catch {
    return ''
  }
}

function resolveDotted (name, state) {
  if (!name) return name
  const parts = name.split('.')
  const resolved = state.importAliases.get(parts[0])
  if (resolved) return parts.length === 1 ? resolved : `${resolved}.${parts.slice(1).join('.')}`
  return name
}

function emit (state, rec) {
  state.records.push(rec)
}

function emitTaint (state, sf, node, entry, extraAttrs) {
  const loc = locOf(sf, node)
  emit(state, {
    t: 'taint',
    role: entry.role,
    sub_kind: entry.sub_kind,
    path: state.path,
    start: loc.start,
    end: loc.end,
    from_qname: state.enclosing(),
    snippet: snippetAt(state, loc.start),
    pattern_id: entry.pattern_id,
    confidence: entry.confidence,
    attrs: extraAttrs || {},
  })
}

// ------------------------------------------------------------------------------------------ export-name prepass
function collectExportedNames (sf, state) {
  for (const stmt of sf.statements) {
    if (ts.canHaveModifiers(stmt) && (ts.getModifiers(stmt) || []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) {
      if (stmt.name && ts.isIdentifier(stmt.name)) state.exportedNames.add(stmt.name.text)
      if (ts.isVariableStatement(stmt)) {
        for (const d of stmt.declarationList.declarations) {
          if (ts.isIdentifier(d.name)) state.exportedNames.add(d.name.text)
        }
      }
    }
    if (ts.isExportAssignment(stmt) && ts.isIdentifier(stmt.expression)) {
      state.exportedNames.add(stmt.expression.text)
    }
    if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
      for (const el of stmt.exportClause.elements) {
        state.exportedNames.add((el.propertyName || el.name).text)
      }
    }
    // CommonJS: module.exports = X / module.exports.foo = X / exports.foo = X
    if (ts.isExpressionStatement(stmt) && ts.isBinaryExpression(stmt.expression) &&
        stmt.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const left = stmt.expression.expression ?? stmt.expression.left
      const leftText = calleeText(left)
      if (leftText === 'module.exports' && ts.isIdentifier(stmt.expression.right)) {
        state.exportedNames.add(stmt.expression.right.text)
      } else if (leftText && (leftText.startsWith('module.exports.') || leftText.startsWith('exports.'))) {
        if (ts.isIdentifier(stmt.expression.right)) state.exportedNames.add(stmt.expression.right.text)
      }
    }
  }
}

function isExportedContext (node, state) {
  if (ts.canHaveModifiers(node) && (ts.getModifiers(node) || []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) return true
  const name = node.name && ts.isIdentifier(node.name) ? node.name.text : null
  return !!name && state.exportedNames.has(name)
}

// ------------------------------------------------------------------------------------------ component heuristic
function containsJsx (node) {
  let found = false
  function walk (n) {
    if (found) return
    if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n) || ts.isJsxFragment(n)) {
      found = true
      return
    }
    ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}

function looksLikeComponent (node, name, sf) {
  if (!name || name[0] !== name[0].toUpperCase() || name[0] === name[0].toLowerCase()) return false
  const typeText = (node.type && safeText(node.type, sf)) || (node.parent && node.parent.type && safeText(node.parent.type, sf)) || ''
  if (/\bFC\b|FunctionComponent|JSX\.Element/.test(typeText)) return true
  return containsJsx(node.body || node)
}

// ------------------------------------------------------------------------------------------ NestJS decorators (bonus, best-effort)
function nestDecoratorCall (node) {
  if (!ts.canHaveDecorators(node)) return []
  return (ts.getDecorators(node) || []).map((d) => d.expression)
}

function nestControllerPrefix (node, sf) {
  for (const expr of nestDecoratorCall(node)) {
    if (ts.isCallExpression(expr) && calleeText(expr.expression) === 'Controller') {
      const a = expr.arguments[0]
      return a && ts.isStringLiteral(a) ? a.text : ''
    }
    if (ts.isIdentifier(expr) && expr.text === 'Controller') return ''
  }
  return null
}

function nestRouteDecorator (node) {
  for (const expr of nestDecoratorCall(node)) {
    const callee = ts.isCallExpression(expr) ? expr.expression : expr
    const name = calleeText(callee)
    if (name && ['Get', 'Post', 'Put', 'Delete', 'Patch', 'Options', 'Head', 'All'].includes(name)) {
      const a = ts.isCallExpression(expr) ? expr.arguments[0] : null
      return { method: name.toUpperCase(), path: a && ts.isStringLiteral(a) ? a.text : '' }
    }
  }
  return null
}

// ------------------------------------------------------------------------------------------ handler description (route args)
// A route handler-position argument is classified for tsapi.py (which does the actual binding, since
// only it knows which file a resolved qname lives in):
//   - 'call':            a CallExpression, e.g. `security.isAuthorized()` or `utils.asyncHandler(x())`.
//                         `chain` walks from the outer call inward through a single-argument nested
//                         call (the common `wrapper(factory())` shape, e.g. Juice Shop's
//                         `utils.asyncHandler(searchProducts())`) so tsapi.py can pick whichever level
//                         resolves to a real, non-middleware handler symbol.
//   - 'inline_function':  an arrow/function expression written directly in the call.
//   - 'ref':              a bare Identifier or (uncalled) PropertyAccessExpression -- a function VALUE
//                         passed by reference, e.g. `ensureFileIsPassed`.
function describeCallChain (node, sf, maxDepth) {
  const chain = []
  let current = node
  for (let i = 0; i < maxDepth && current && ts.isCallExpression(current); i++) {
    chain.push({ text: safeText(current, sf).slice(0, 160), calleeText: calleeText(current.expression) })
    const nestedCalls = (current.arguments || []).filter((a) => ts.isCallExpression(a))
    if (nestedCalls.length !== 1) break
    current = nestedCalls[0]
  }
  return chain
}

function describeHandlerArg (node, sf) {
  if (ts.isCallExpression(node)) {
    return { kind: 'call', chain: describeCallChain(node, sf, 3) }
  }
  if (isFunctionLikeNode(node)) {
    return { kind: 'inline_function', text: '<inline function>' }
  }
  if (ts.isIdentifier(node)) {
    return { kind: 'ref', text: node.text, calleeText: node.text }
  }
  if (ts.isPropertyAccessExpression(node)) {
    return { kind: 'ref', text: safeText(node, sf).slice(0, 120), calleeText: calleeText(node) }
  }
  return { kind: 'ref', text: safeText(node, sf).slice(0, 80), calleeText: null }
}

// ------------------------------------------------------------------------------------------ core visitor
function visit (node, sf, state) {
  if (ts.isImportDeclaration(node)) {
    handleImport(node, sf, state)
  } else if (ts.isVariableDeclaration(node)) {
    handleVariableDeclaration(node, sf, state)
  } else if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
    handleClass(node, sf, state)
    return
  } else if (
    ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node) ||
    ts.isArrowFunction(node) || ts.isFunctionExpression(node)
  ) {
    if (node.body) {
      handleFunctionLike(node, sf, state)
      return
    }
  } else if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
    handleCallOrNew(node, sf, state)
  } else if (ts.isPropertyAccessExpression(node)) {
    handleMemberAccess(node, sf, state)
  } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    handleAssignment(node, sf, state)
  } else if (ts.isJsxAttribute(node)) {
    handleJsxAttribute(node, sf, state)
  }
  ts.forEachChild(node, (child) => visit(child, sf, state))
}

function paramNameText (name) {
  if (ts.isIdentifier(name)) return name.text
  return '<pattern>'
}

function paramsSignature (node, sf) {
  try {
    return (node.parameters || []).map((p) => safeText(p, sf)).join(', ')
  } catch {
    return ''
  }
}

// The alias map (state.importAliases) exists ONLY to resolve a bare renamed named-import (e.g.
// `import { exec as run } from 'child_process'; run(x)` -> callee text "run" needs to become
// "child_process.exec" to match the `child_process.exec` pattern table entry). Default and namespace
// imports are deliberately NOT aliased: their local binding name (`fs`, `axios`, `express`, ...) is
// already exactly what the (two-segment) pattern tables expect as written, and resolving it to a file
// path or a `node:`-prefixed specifier would break that match (`fs.readFile` -> `node:fs.readFile`).
function bareModuleName (spec) {
  if (spec.startsWith('.')) return null
  return spec.replace(/^node:/, '').split('/')[0]
}

// For a relative specifier, the module's dotted qname (matching how symbols in that file are named --
// see `moduleQName`), so `target: "<modQName>.<exportedName>"` on a named-import ref can be looked up
// directly against the symbol table for precise (non-ambiguous) cross-file handler resolution. Returns
// null for bare package specifiers (nothing in our own symbol table to resolve to).
function qnameForSpecifier (spec, fromRelPath) {
  if (!spec.startsWith('.')) return null
  return moduleQName(resolveModuleSpecifier(spec, fromRelPath))
}

function handleImport (node, sf, state) {
  if (!node.moduleSpecifier || !ts.isStringLiteral(node.moduleSpecifier)) return
  const spec = node.moduleSpecifier.text
  const resolved = resolveModuleSpecifier(spec, state.path)
  const bare = bareModuleName(spec)
  const modQName = qnameForSpecifier(spec, state.path)
  const loc = locOf(sf, node)
  const clause = node.importClause
  if (!clause) {
    emit(state, { t: 'ref', kind: 'import', from_qname: state.enclosing(), target: resolved, path: state.path, start: loc.start, end: loc.end, args: null })
    return
  }
  if (clause.name) {
    emit(state, { t: 'ref', kind: 'import', from_qname: state.enclosing(), target: resolved, path: state.path, start: loc.start, end: loc.end, args: `as ${clause.name.text}` })
  }
  if (clause.namedBindings) {
    if (ts.isNamespaceImport(clause.namedBindings)) {
      // Use the module's dotted qname when resolvable (relative import), so `security.isAuthorized`
      // after `import * as security from './lib/insecurity'` can be looked up as exactly
      // "lib.insecurity.isAuthorized" against the symbol table (see qnameForSpecifier / tsapi.py's
      // per-file import-target map) instead of only the raw file path.
      emit(state, { t: 'ref', kind: 'import', from_qname: state.enclosing(), target: modQName || resolved, path: state.path, start: loc.start, end: loc.end, args: `as ${clause.namedBindings.name.text} (namespace)` })
    } else if (ts.isNamedImports(clause.namedBindings)) {
      for (const el of clause.namedBindings.elements) {
        const imported = (el.propertyName || el.name).text
        const local = el.name.text
        if (bare) state.importAliases.set(local, `${bare}.${imported}`)
        const target = modQName ? `${modQName}.${imported}` : `${resolved}.${imported}`
        emit(state, { t: 'ref', kind: 'import', from_qname: state.enclosing(), target, path: state.path, start: loc.start, end: loc.end, args: local !== imported ? `as ${local}` : null })
      }
    }
  }
}

function handleVariableDeclaration (decl, sf, state) {
  if (!decl.initializer) return
  const init = decl.initializer
  if (ts.isCallExpression(init)) {
    const dn = calleeText(init.expression)
    if (dn === 'require' && init.arguments[0] && ts.isStringLiteral(init.arguments[0])) {
      const spec = init.arguments[0].text
      const resolved = resolveModuleSpecifier(spec, state.path)
      const modQName = qnameForSpecifier(spec, state.path)
      const loc = locOf(sf, decl)
      if (ts.isIdentifier(decl.name)) {
        // whole-module require -- no aliasing (see note above handleImport)
        emit(state, { t: 'ref', kind: 'import', from_qname: state.enclosing(), target: resolved, path: state.path, start: loc.start, end: loc.end, args: `as ${decl.name.text}` })
      } else if (ts.isObjectBindingPattern(decl.name)) {
        const bare = bareModuleName(spec)
        for (const el of decl.name.elements) {
          if (!ts.isBindingElement(el) || !ts.isIdentifier(el.name)) continue
          const imported = (el.propertyName && ts.isIdentifier(el.propertyName)) ? el.propertyName.text : el.name.text
          if (bare) state.importAliases.set(el.name.text, `${bare}.${imported}`)
          const target = modQName ? `${modQName}.${imported}` : `${resolved}.${imported}`
          emit(state, { t: 'ref', kind: 'import', from_qname: state.enclosing(), target, path: state.path, start: loc.start, end: loc.end, args: el.name.text !== imported ? `as ${el.name.text}` : null })
        }
      }
    }
    if (dn && matchDotted(dn, 'Router') && ts.isIdentifier(decl.name)) {
      state.routerVars.add(decl.name.text)
    }
  }
}

function handleClass (node, sf, state) {
  const name = node.name ? node.name.text : `anonymous_L${lineOf(sf, node.getStart(sf))}`
  const qname = `${state.enclosing()}.${name}`
  const modifiers = []
  if (isExportedContext(node, state)) modifiers.push('exported')
  if (ts.canHaveDecorators(node) && (ts.getDecorators(node) || []).length) modifiers.push('decorated')
  const loc = locOf(sf, node)
  emit(state, { t: 'symbol', kind: 'class', name, qname, path: state.path, start: loc.start, end: loc.end, parent_qname: state.enclosing(), signature: null, modifiers, attrs: {} })

  if (node.heritageClauses) {
    for (const h of node.heritageClauses) {
      for (const t of h.types) {
        const target = calleeText(t.expression) || safeText(t.expression, sf)
        const kind = h.token === ts.SyntaxKind.ExtendsKeyword ? 'extends' : 'implements'
        emit(state, { t: 'ref', kind, from_qname: qname, target, path: state.path, start: loc.start, end: loc.start, args: null })
      }
    }
  }

  const controllerPrefix = nestControllerPrefix(node, sf)
  state.qualStack.push(qname)
  state.containerStack.push('class')
  state.controllerPrefixStack.push(controllerPrefix)
  for (const member of node.members) visit(member, sf, state)
  state.controllerPrefixStack.pop()
  state.containerStack.pop()
  state.qualStack.pop()
}

function handleFunctionLike (node, sf, state) {
  const isMethod = state.containerStack[state.containerStack.length - 1] === 'class'
  let name = null
  if (node.name && ts.isIdentifier(node.name)) name = node.name.text
  if (!name && node.parent) {
    if (ts.isVariableDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) name = node.parent.name.text
    else if (ts.isPropertyAssignment(node.parent) && ts.isIdentifier(node.parent.name)) name = node.parent.name.text
    else if (ts.isPropertyDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) name = node.parent.name.text
  }
  if (!name) name = `anonymous_L${lineOf(sf, node.getStart(sf))}`

  const qname = `${state.enclosing()}.${name}`
  const isComponent = !isMethod && looksLikeComponent(node, name, sf)
  const kind = isMethod ? 'method' : (isComponent ? 'component' : 'function')
  const modifiers = []
  if (ts.canHaveModifiers(node)) {
    for (const m of ts.getModifiers(node) || []) {
      if (m.kind === ts.SyntaxKind.AsyncKeyword) modifiers.push('async')
      if (m.kind === ts.SyntaxKind.StaticKeyword) modifiers.push('static')
      if (m.kind === ts.SyntaxKind.PrivateKeyword) modifiers.push('private')
      if (m.kind === ts.SyntaxKind.ProtectedKeyword) modifiers.push('protected')
      if (m.kind === ts.SyntaxKind.PublicKeyword) modifiers.push('public')
    }
  }
  if (isExportedContext(node, state)) modifiers.push('exported')
  if (ts.canHaveDecorators(node) && (ts.getDecorators(node) || []).length) modifiers.push('decorated')

  const params = (node.parameters || []).map((p) => ({ name: paramNameText(p.name), annotation: p.type ? safeText(p.type, sf) : null }))
  const loc = locOf(sf, node)
  emit(state, {
    t: 'symbol', kind, name, qname, path: state.path, start: loc.start, end: loc.end,
    parent_qname: state.enclosing(), signature: paramsSignature(node, sf), modifiers, attrs: { params },
  })

  // destructured-parameter prop sources, e.g. function Comp({ html }) {}
  for (const p of node.parameters || []) {
    if (ts.isObjectBindingPattern(p.name)) {
      for (const el of p.name.elements) {
        if (ts.isBindingElement(el) && ts.isIdentifier(el.name)) {
          const propName = (el.propertyName && ts.isIdentifier(el.propertyName)) ? el.propertyName.text : el.name.text
          const spec = PROP_SOURCES.find((e) => e.name === propName)
          if (spec) emitTaint(state, sf, el, spec, { param: propName })
        }
      }
    }
  }

  // NestJS method route decorator (bonus)
  if (isMethod) {
    const routeDeco = nestRouteDecorator(node)
    const controllerPrefix = state.controllerPrefixStack[state.controllerPrefixStack.length - 1]
    if (routeDeco && controllerPrefix !== null) {
      const fullPath = joinPaths(controllerPrefix, routeDeco.path)
      emit(state, {
        t: 'route', methods: [routeDeco.method === 'ALL' ? 'ANY' : routeDeco.method], path: fullPath,
        handler_text: qname, handler_ref_qname: qname, handler_ref_name: null, middleware: [], path_params: routeParamNames(fullPath),
        file: state.path, start: loc.start, end: loc.end,
      })
    }
  }

  state.qualStack.push(qname)
  state.containerStack.push('function')
  if (node.body) {
    if (ts.isBlock(node.body)) {
      for (const stmt of node.body.statements) visit(stmt, sf, state)
    } else {
      visit(node.body, sf, state)
    }
  }
  state.containerStack.pop()
  state.qualStack.pop()
}

function joinPaths (a, b) {
  const left = (a || '').replace(/\/$/, '')
  const right = (b || '')
  if (!right) return left || '/'
  return right.startsWith('/') ? `${left}${right}` : `${left}/${right}`
}

function handleMemberAccess (node, sf, state) {
  const ownerText = resolveDotted(calleeText(node.expression), state)
  const ownerSuffix = ownerText ? ownerText.split('.').pop() : null
  if (!ownerSuffix) return
  const attr = node.name.text
  for (const entry of MEMBER_SOURCES) {
    if (entry.owner === ownerSuffix && entry.attr === attr) {
      emitTaint(state, sf, node, entry)
    }
  }
}

function handleAssignment (node, sf, state) {
  const left = node.left
  if (!ts.isPropertyAccessExpression(left)) return
  const ownerText = resolveDotted(calleeText(left.expression), state)
  const ownerSuffix = ownerText ? ownerText.split('.').pop() : null
  const attr = left.name.text
  for (const entry of ASSIGN_SINKS) {
    if ((entry.owner === '*' || entry.owner === ownerSuffix) && entry.attr === attr) {
      emitTaint(state, sf, node, entry)
    }
  }
}

function handleJsxAttribute (node, sf, state) {
  const attrName = node.name.getText(sf)
  const isDynamic = !!(node.initializer && ts.isJsxExpression(node.initializer))
  for (const entry of JSX_SINKS) {
    if (entry.attr !== attrName) continue
    if (entry.require_nonliteral && !isDynamic) continue
    emitTaint(state, sf, node, entry, { attr: attrName })
  }
}

function handleCallOrNew (node, sf, state) {
  const isNew = ts.isNewExpression(node)
  const isDynamicImport = !isNew && node.expression && node.expression.kind === ts.SyntaxKind.ImportKeyword
  const dnRaw = isDynamicImport ? 'import' : calleeText(node.expression)
  const dn = dnRaw ? resolveDotted(dnRaw, state) : null
  const loc = locOf(sf, node)
  const args = node.arguments ? Array.from(node.arguments) : []
  const argsText = args.map((a) => safeText(a, sf)).join(', ').slice(0, 500)

  if (dn) {
    emit(state, { t: 'ref', kind: isNew ? 'new' : 'call', from_qname: state.enclosing(), target: dn, path: state.path, start: loc.start, end: loc.end, args: argsText || null })
  }

  if (isDynamicImport && args[0] && !isLiteralStringy(args[0])) {
    emitTaint(state, sf, node, { role: 'sink', sub_kind: 'file_include', pattern_id: 'js.node.import.dynamic', confidence: 'medium' })
  }

  if (!isNew && ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
    const ownerText = calleeText(node.expression.expression)
    const ownerSuffix = ownerText ? ownerText.split('.').pop() : null
    const method = node.expression.name.text
    if ((ownerSuffix === 'app' || ownerSuffix === 'router') && HTTP_METHODS.has(method)) {
      tryEmitRoute(node, sf, state, method)
    } else if ((ownerSuffix === 'app' || ownerSuffix === 'router') && method === 'use') {
      tryEmitUseMount(node, sf, state)
    }
  }

  if (dn) {
    for (const entry of CALL_SOURCES) {
      if (matchDotted(dn, entry.pattern) && argCheckPasses(entry.arg_check, args, entry.arg_index)) {
        emitTaint(state, sf, node, entry)
      }
    }
    for (const entry of CALL_SINKS) {
      if (matchDotted(dn, entry.pattern) && argCheckPasses(entry.arg_check, args, entry.arg_index)) {
        emitTaint(state, sf, node, entry)
      }
    }
    for (const entry of CALL_SANITIZERS) {
      if (matchDotted(dn, entry.pattern)) emitTaint(state, sf, node, entry)
    }
    for (const entry of CALL_GUARDS) {
      if (matchDotted(dn, entry.pattern)) emitTaint(state, sf, node, entry)
    }
  }
}

function tryEmitRoute (node, sf, state, method) {
  const args = Array.from(node.arguments || [])
  if (!args.length) return
  const pathArg = args[0]
  let pathText = null
  if (isLiteralStringy(pathArg)) {
    pathText = pathArg.text
  } else if (ts.isArrayLiteralExpression(pathArg)) {
    const lits = pathArg.elements.filter((e) => isLiteralStringy(e)).map((e) => e.text)
    if (lits.length) pathText = lits[0]
  }
  if (pathText === null) return

  const handlerArgs = args.slice(1)
  if (!handlerArgs.length) return
  // Classification (call chain vs. plain function reference) only; tsapi.py does the actual
  // handler-vs-middleware decision because only it has the cross-file symbol table (a call's callee
  // may resolve to a routes/*.ts factory -- the real handler -- or to lib/insecurity.ts-style guard
  // middleware, and only the file the resolved symbol lives in tells them apart).
  const handlerArgsDesc = handlerArgs.map((a) => describeHandlerArg(a, sf))
  const loc = locOf(sf, node)
  emit(state, {
    t: 'route',
    methods: [method.toUpperCase() === 'ALL' ? 'ANY' : method.toUpperCase()],
    path: pathText,
    handler_args: handlerArgsDesc,
    path_params: routeParamNames(pathText),
    file: state.path,
    start: loc.start,
    end: loc.end,
  })
}

function tryEmitUseMount (node, sf, state) {
  const args = Array.from(node.arguments || [])
  if (args.length < 2) return
  const pathArg = args[0]
  if (!isLiteralStringy(pathArg)) return
  const mountArg = args[args.length - 1]
  if (!ts.isIdentifier(mountArg) || !state.routerVars.has(mountArg.text)) return
  const loc = locOf(sf, node)
  emit(state, {
    t: 'route',
    methods: ['ANY'],
    path: pathArg.text,
    handler_text: `mount:${mountArg.text}`,
    handler_ref_qname: null,
    handler_ref_name: null,
    middleware: [],
    path_params: routeParamNames(pathArg.text),
    file: state.path,
    start: loc.start,
    end: loc.end,
  })
}

// ------------------------------------------------------------------------------------------ per-file driver
function indexFile (relPath) {
  const abs = path.join(ROOT, relPath)
  let text
  try {
    text = fs.readFileSync(abs, 'utf8')
  } catch (err) {
    return [{ t: 'parse_failed', path: relPath, error: String(err && err.message || err) }]
  }
  let sf
  try {
    sf = ts.createSourceFile(relPath, text, ts.ScriptTarget.Latest, true, scriptKindFor(relPath))
  } catch (err) {
    return [{ t: 'parse_failed', path: relPath, error: String(err && err.message || err) }]
  }
  try {
    const state = new State(relPath, text)
    collectExportedNames(sf, state)
    const lineCount = state.lines.length
    emit(state, {
      t: 'symbol', kind: 'module', name: path.basename(relPath), qname: state.qualStack[0], path: relPath,
      start: 1, end: Math.max(1, lineCount), parent_qname: null, signature: null, modifiers: [], attrs: {},
    })
    for (const stmt of sf.statements) visit(stmt, sf, state)
    return state.records
  } catch (err) {
    return [{ t: 'parse_failed', path: relPath, error: `walk error: ${String(err && err.stack || err)}` }]
  }
}

// ------------------------------------------------------------------------------------------ main
let written = 0
for (const relPath of fileList) {
  const records = indexFile(relPath)
  for (const rec of records) {
    outStream.write(JSON.stringify(rec) + '\n')
    written++
  }
}
outStream.end(() => {
  process.stderr.write(`ts-index: ${fileList.length} files -> ${written} records\n`)
})
