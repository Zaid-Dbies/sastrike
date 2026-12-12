# rules/sastrike — Sastrike's own Opengrep rules

These rules supplement the upstream [`opengrep-rules`](https://github.com/opengrep/opengrep-rules)
(pinned at commit `f1d2b562b414`, see `src/sastrike/engine/opengrep/install.py`) with framework-specific
checks the generic ruleset doesn't cover: Laravel semantics (`php/`), React/Express idioms
(`javascript/`), and Flask/Django idioms (`python/`). `src/sastrike/engine/opengrep/rules.py` builds the
`--config` list from whichever of these directories are relevant to the stacks actually present in a
target.

## Layout

```
rules/sastrike/
  php/laravel-*.yaml        13 Laravel-specific rules
  javascript/*.yaml         4 React/Express rules
  python/*.yaml             4 Flask rules
```

Each rule follows the [Opengrep/Semgrep rule schema](https://semgrep.dev/docs/writing-rules/rule-syntax):
taint mode (`mode: taint`, `pattern-sources`/`pattern-sinks`/`pattern-sanitizers`) where the
vulnerability is a source-to-sink dataflow problem, and search mode (`pattern`/`pattern-either`/
`pattern-regex`) for structural/configuration checks (e.g. an empty `$guarded`, `APP_DEBUG` hardcoded
true) that aren't naturally a taint flow. Every rule carries `metadata.cwe`, `metadata.owasp`,
`metadata.category`, `metadata.confidence`/`likelihood`/`impact`, and `metadata.references`, which
`engine/sarif.py` and `engine/categories.py` read back out when turning SARIF results into `Finding`s.

Rule ids are namespaced `sastrike.<stack>.<category>.<short-name>`, e.g.
`sastrike.laravel.sqli.raw-query`, `sastrike.javascript.xss.dangerously-set-inner-html`,
`sastrike.python.ssti.render-template-string-request`.

## Laravel (`php/`) — 13 rules

| id | mode | what it catches |
|---|---|---|
| `sastrike.laravel.sqli.raw-query` | taint | request data reaching `whereRaw`/`selectRaw`/`orderByRaw`/`havingRaw`/`DB::raw`/`DB::select`/`DB::statement`/`DB::unprepared` |
| `sastrike.laravel.xss.blade-raw-echo` | regex | `{!! !!}` (unescaped Blade echo) of request-derived data |
| `sastrike.laravel.open-redirect.redirect-to` | taint | request data reaching `redirect()->to()`/`->away()` |
| `sastrike.laravel.ssrf.http-client` | taint | request data reaching `Http::get/post/put/delete/patch` |
| `sastrike.laravel.path-traversal.storage-file-ops` | taint | request data reaching `Storage::get/put/delete/exists/path`, `file_get_contents`, `file_put_contents`, `fopen`, `unlink`, `include`/`require` |
| `sastrike.laravel.command-injection.exec-family` | taint | request data reaching `exec`/`shell_exec`/`system`/`passthru`/`proc_open`/`popen` |
| `sastrike.laravel.mass-assignment.create-with-all` | search | `Model::create($request->all())` |
| `sastrike.laravel.mass-assignment.fill-with-all` | search | `->fill($request->all())` / `->update($request->all())` |
| `sastrike.laravel.deserialization.unserialize-tainted` | taint | request/cookie data reaching `unserialize()` |
| `sastrike.laravel.mass-assignment.guarded-or-fillable-wildcard` | regex | `protected $guarded = [];` or `protected $fillable = ['*'];` |
| `sastrike.laravel.config.debug-true` | regex | `'debug' => true` / `env('APP_DEBUG', true)` hardcoded |
| `sastrike.laravel.csrf.except-route` | regex | a non-empty `VerifyCsrfToken::$except` entry |
| `sastrike.laravel.authz.without-middleware` | search | `->withoutMiddleware(...)` on a route |

Sources shared by the taint rules: `$request->input/get/all/query/post/route/header/cookie(...)`,
`request(...)`, `Request::input(...)`, `$request->$attr`. Sanitizers: `(int) $x`, `intval()`, `e()`,
`htmlspecialchars()`, `escapeshellarg()`, `basename()`. `$request->validated()` is **not** a general
sanitizer — it's only meaningful for mass assignment, and the two mass-assignment rules
above explicitly treat `Model::create($request->validated())` / `->fill($request->validated())` as safe
via `pattern-not`.

## React/Express (`javascript/`) — 4 rules

`sastrike.javascript.xss.dangerously-set-inner-html` (dangerouslySetInnerHTML from props/state/URL,
taint), `sastrike.javascript.xss.javascript-url-href` (`javascript:` URL in `href`, regex),
`sastrike.javascript.code-injection.eval-of-location` (`eval()`/`new Function()` of URL-derived data,
taint), `sastrike.javascript.open-redirect.express-redirect-query` (`res.redirect(req.query.x)`, taint).

## Flask (`python/`) — 4 rules

`sastrike.python.open-redirect.flask-redirect-args` (`redirect(request.args...)`, taint),
`sastrike.python.command-injection.subprocess-request-input` (request data reaching
`subprocess.run/call/Popen`/`os.system`, taint), `sastrike.python.sqli.cursor-execute-fstring` (request
data in the SQL-string argument of `cursor.execute()`/`executescript()`, taint — `focus-metavariable`
targets the first argument only, so a parameterized `cursor.execute(sql, (params,))` call is not
flagged), `sastrike.python.ssti.render-template-string-request` (request data as the template itself,
taint).

## Testing

Every rule has a paired fixture under `tests/fixtures/opengrep/<short-name>.<ext>` using the
semgrep/opengrep `# ruleid: <id>` / `# ok: <id>` comment-annotation convention (the line right after a
`ruleid:` comment must be flagged; the line after an `ok:` comment must not be). The mapping from rule
id to (rule yaml, fixture) lives in `tests/fixtures/opengrep/manifest.json`.
`tests/test_opengrep_rules.py` runs each rule against its fixture with the real opengrep binary (skips
if the binary isn't installed) and asserts exactly that.
