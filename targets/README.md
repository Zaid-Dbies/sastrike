# targets/

Put the code you want to scan here, one folder per project, or point `sastrike scan` at any folder
on your machine. Everything in this directory except this file is ignored by git, so the code you
scan is never committed.

## Answer keys (optional)

Three features measure Sastrike against a known-vulnerable app and need an answer key at
`targets/<name>/GROUND-TRUTH.yaml`:

- `sastrike eval` scores a run against the key.
- `sastrike kb verify` scores a knowledge-base change against a frozen baseline.
- Adopting a new detection rule tests it against the keys first.

No answer key ships with Sastrike. Without one, these features stop with a clear message and nothing
else is affected.
