# sastrike/php-tools:8.3

Docker image that carries every PHP/Laravel analysis tool Sastrike needs. PHP code from a
scanned target is **only ever** read inside a container built from this image — `--network none`
for every step except the explicit `composer install` step (network ON, gated by
`docker.allow_composer_install` in `config/engines.yaml`).

## Build

Build from the **repo root** (the context must include `sidecars/`):

```sh
docker build -t sastrike/php-tools:8.3 -f docker/php-tools/Dockerfile .
```

## Base image

`php:8.3-cli-bookworm`, pinned by digest:
`sha256:013e2a0fab922e925d12c1546a58ab8ca4480ac22507894a1f18025707098414`.
`mbstring`, `xml`, `dom`, `simplexml`, `tokenizer`, `curl`, `ctype`, `json` and
`opcache` are already compiled into this base image (verified with `php -m`); `zip`, `pcntl`,
`exif` and `gd` are built from source via `docker-php-ext-install`. `exif`/`gd` were added after
`composer install` refused to run against a real target (`spatie/image`, `phpoffice/phpspreadsheet`
platform requirements) — static analysis never executes the target's image-processing code, but
Composer still needs the extensions declared to build the autoload tree Psalm/PHPStan use for type
resolution. `--ignore-platform-reqs` on the `composer install` call itself is a second safety net
for any other extension a specific target might declare and not actually need for analysis.

Composer is copied from the official `composer:2` image, pinned by digest:
`sha256:a5f59b9fd2faf31218632be4809dc6491761085e8064c31dc3b84378c48c248b`.

## Installed tool versions (exact, as built and verified)

| Tool | Version | How installed |
|---|---|---|
| PHP | 8.3.33 (cli, NTS) | base image |
| Composer | 2.10.3 | copied binary from `composer:2` |
| vimeo/psalm | **6.18.0** | `composer global require` |
| psalm/plugin-laravel | **v3.16.1** | `composer global require`, same global vendor tree as psalm |
| phpstan/phpstan | **2.2.14** (`^2.2`) | `composer global require` |
| larastan/larastan | **v3.12.2** (`^3.12`) | `composer global require` |
| nikic/php-parser (global copy) | **v5.9.0** (`^5.0`) | `composer global require` |
| progpilot | **1.3.0** | downloaded phar, sha256-verified (see below) |
| sidecar `nikic/php-parser` | v5.9.0 | `sidecars/php-index/composer.json` (`^5.0`) |
| sidecar `illuminate/view` (+container/filesystem/events/support) | v11.51.0 | `sidecars/php-index/composer.json` (`^11.0`) |

### Why psalm 6.18.0 + psalm/plugin-laravel v3.16.1 (not psalm ^5, not the plugin's v4.x line)

`psalm/plugin-laravel` v4.x (the current default tag) requires `vimeo/psalm:^7.0.0-beta19` — a
pre-release major version, not something to pin a security tool to. Checked every plugin release
on Packagist (`https://repo.packagist.org/p2/psalm/plugin-laravel.json`) and found `v3.16.1` is
the newest release still requiring a **stable** Psalm: `vimeo/psalm:^6.16.1`. Psalm 6.18.0 (the
newest 6.x release) satisfies that constraint, so the pair `psalm 6.18.0` + `psalm/plugin-laravel
v3.16.1` is the newest fully-stable combination — psalm ^5 was not needed.

Psalm and its Laravel plugin are installed together in **one** `composer global require` call so
they land in the same global `vendor/` tree; Psalm's own autoloader can then resolve
`Psalm\LaravelPlugin\Plugin` when `psalm.xml` references it (verified:
`php -r 'require "/root/.composer/vendor/autoload.php"; var_dump(class_exists("Psalm\\LaravelPlugin\\Plugin"));'`
prints `bool(true)`).

### progpilot: phar, not `composer global require`

`designsecurity/progpilot` exists on Packagist but does not reliably ship a usable global
`bin/progpilot` script. The GitHub release phar (pinned by version+sha256) is the deterministic path, so
it's used here as the **primary** path for reproducibility:

```
https://github.com/designsecurity/progpilot/releases/download/v1.3.0/progpilot_v1.3.0.phar
sha256: e95979fa4a562daffbfb66012f7fab2f4ff47692d16284337a8fc48d5247d203
```

The Dockerfile downloads it and verifies the hash with `sha256sum -c` at build time; the build
fails if the hash doesn't match. A tiny wrapper script at `/usr/local/bin/progpilot` runs
`php /usr/local/bin/progpilot.phar "$@"`.

**Known limitation** (see `src/sastrike/engine/php/progpilot.py`): progpilot's built-in taint
signatures only cover raw PHP (`$_GET`/`$_POST`, `mysqli_*`, `exec`/`system`, `echo`, …). It has no
Laravel-aware signatures (`Request::input()`, Eloquent, `whereRaw`, facades, …), verified by
running it against a hand-written vulnerable plain-PHP file (caught SQLi/XSS/command-injection
immediately) versus the Laravel fixture (`tests/fixtures/php/laravel-sample`, found nothing).
progpilot's config schema for custom sources/sinks is undocumented and not reliably discoverable,
so `progpilot.json` is written as `{}` (keeps built-in defaults) rather than guessed at. This is a
real gap in the deterministic-engine coverage for Laravel-specific PHP, called out explicitly
rather than silently accepted — `php_parser`'s own pattern table (`patterns.py`) and Psalm's taint
mode are what actually cover Laravel taint in practice.

### psalm/plugin-laravel and Larastan both try to BOOT the target's actual app — and can crash

Both plugins don't just parse the target statically: `Psalm\LaravelPlugin\Bootstrap\ApplicationProvider`
and Larastan's `orchestra/testbench`-based `ApplicationResolver` fully instantiate the target's
Laravel application to introspect real container bindings/facades for smarter inference. Because
both are `composer global require`d into `/root/.composer/vendor` (by design — a
target's own vendor/ almost never ships `orchestra/testbench`, a normally test-only dependency),
that boot runs against the **globally pinned** Illuminate version, not necessarily the target's.
Verified crashing against a real Laravel 13.17 target:
`Class "Illuminate\Foundation\AliasLoader" not found` (psalm/plugin-laravel) and
`Class "Illuminate\Foundation\Configuration\ApplicationBuilder" not found` (Larastan) — both
inside the plugin's own bootstrap code, not the target's. `psalm.py`/`phpstan.py` now retry once
automatically with the Laravel plugin / Larastan disabled when this happens, so the scan still
completes with generic (non-Laravel-aware) results instead of losing the whole run — see
`_run_psalm`/`_run_phpstan` and `EngineRun.error` on the returned result, which records that the
fallback fired. A future revision should install these plugins into the *target's own* vendor tree
when it already has `orchestra/testbench` (some do), and skip them entirely otherwise, rather than
relying on a global install + crash + retry.

## Non-root runtime

Everything after the build steps runs as `sastrike` (uid 10001). The target is mounted read-only at
`/target`; `/out` is the adapter's writable scratch directory. `/root/.composer` (owned by root,
created during the build) is made world-readable (`chmod o+rx /root`, `chmod -R a+rX
/root/.composer`) so the non-root runtime user can still execute `psalm`/`phpstan` and PHPStan can
still `includes:` Larastan's `extension.neon` from `/root/.composer/vendor/larastan/larastan/extension.neon`
at analysis time.

### Known limitation: grafting a cached vendor/ into a target that has none (Docker Desktop for Mac)

When a target ships no `vendor/` of its own, `engine/php/docker.py` mounts a cached one from
`cache_dir/vendor` at `/target/vendor` so Psalm/PHPStan/Blade can see real framework classes. On
Docker Desktop for Mac (virtiofs/gRPC-FUSE), nesting that bind mount under an **outer `:ro`**
`/target` mount fails outright: `mkdirat .../target/vendor: read-only file system` — `runc` cannot
create the missing `/target/vendor` mountpoint directory inside a read-only bind mount when it
doesn't already exist on the host target. We will not create that directory on the host target
(scanned code must never be written to), so the only safe fallback is to drop `:ro` on `/target`
at the Docker level **only for this grafted-vendor case**; whenever a target ships its own
`vendor/` (the common case), the mount stays fully read-only as designed. Composer's own
`--no-scripts` still blocks arbitrary code execution during `composer install`. This was hit and
fixed against a real 4,000-file Laravel 12 target — a future
revision should instead mount vendor at a top-level, non-nested path and plumb `COMPOSER_VENDOR_DIR`
through to Composer/Psalm/PHPStan to restore the strict read-only guarantee in all cases.

No `ENTRYPOINT`/`CMD` — every adapter passes its command explicitly:

```sh
php /opt/php-index/dump.php --root=/target --files=/out/files.txt --out=/out/dump.jsonl
php /opt/php-index/blade.php --root=/target --out=/out
psalm --config=/out/psalm.xml --taint-analysis --output-format=sarif --report=/out/psalm.sarif --no-cache --threads=4 --no-progress
phpstan analyse --configuration=/out/phpstan.neon --error-format=json --no-progress
progpilot --configuration=/out/progpilot.json /target
```

## Worker mode (Docker Compose)

`docker-compose.yml` does not use `docker run` for these tools. It builds this Dockerfile's `worker`
target and keeps two containers of it running: `php-tools` (no network) and `php-composer` (network,
composer only). Sastrike leaves a job file in a folder it shares with each one, and `worker.php` runs
it and writes the result back. The file layout is described at the top of
`src/sastrike/engine/php/spool.py`.

What the worker guarantees:

- One job at a time. `/target`, `/out` and `/work` are links it points at the current job's folders.
- It starts as root with six capabilities (SETUID, SETGID, KILL, CHOWN, FOWNER, DAC_OVERRIDE) and
  nothing else. Every job runs as the separate user `sastrike-job` (10002) with no capabilities and
  `no-new-privs`, so a job cannot signal the worker or read the job queue.
- After each job it kills every other process in the container, empties `/tmp`, and hands the job's
  folder back to Sastrike's user. The system itself is mounted read-only.

Without `SASTRIKE_PHP_WORK` set (running from source), the tools are started with `docker run` as
described above.
