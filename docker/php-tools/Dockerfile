# Sastrike PHP/Laravel toolbox image.
#
# Build from the REPO ROOT so the build context includes sidecars/:
#   docker build -t sastrike/php-tools:8.3 -f docker/php-tools/Dockerfile .
#
# Runtime contract (see src/sastrike/engine/php/docker.py):
#   docker run --rm --network none -v <target>:/target:ro -v <out>:/out sastrike/php-tools:8.3 <cmd> <args...>
# No ENTRYPOINT — every adapter passes its command explicitly (php /opt/php-index/dump.php ...,
# psalm ..., phpstan ..., progpilot ...). Runs as a non-root user; the target is read-only.

FROM php:8.3-cli-bookworm@sha256:013e2a0fab922e925d12c1546a58ab8ca4480ac22507894a1f18025707098414 AS base

LABEL org.opencontainers.image.title="sastrike/php-tools" \
      org.opencontainers.image.description="PHP 8.3 CLI + nikic/php-parser sidecar + Psalm(taint)/PHPStan+Larastan/progpilot for Sastrike"

# ---------------------------------------------------------------- system deps + PHP extensions
# mbstring/xml/dom/simplexml/tokenizer/curl/opcache/ctype/json are already compiled into the
# php:8.3-cli-bookworm base image (verified via `php -m`); zip/pcntl/exif/gd need building. gd and
# exif are common `composer install` platform requirements for real Laravel apps (image processing
# libs like spatie/image, phpoffice/phpspreadsheet) — without them `composer install` refuses to
# run at all, even though static analysis never executes the target's image code.
RUN apt-get update && apt-get install -y --no-install-recommends \
        unzip \
        git \
        ca-certificates \
        libzip-dev \
        libpng-dev \
        libjpeg62-turbo-dev \
        libwebp-dev \
        libfreetype6-dev \
    && docker-php-ext-configure gd --with-jpeg --with-webp --with-freetype \
    && docker-php-ext-install -j"$(nproc)" \
        zip \
        pcntl \
        exif \
        gd \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------- composer (copied from the official image, pinned by digest)
COPY --from=composer:2@sha256:a5f59b9fd2faf31218632be4809dc6491761085e8064c31dc3b84378c48c248b /usr/bin/composer /usr/bin/composer

# COMPOSER_ALLOW_SUPERUSER is deliberately NOT in the runtime ENV: at runtime every composer call runs
# as the non-root `sastrike` user (engine/php/docker.py, --user 10001:10001) with --no-plugins
# --no-scripts. Only the two build-time steps below, which run as root, set it inline.
ENV COMPOSER_NO_INTERACTION=1 \
    PATH="/root/.composer/vendor/bin:/usr/local/bin:${PATH}"

# ---------------------------------------------------------------- global analysis tools (pinned versions — see README.md)
# psalm/plugin-laravel v3.16.1 is the newest release still on the vimeo/psalm ^6 line (v4.x moved to
# psalm ^7.0.0-beta); psalm 6.18.0 satisfies its ^6.16.1 constraint. Installing psalm and the plugin
# together in ONE `composer global require` puts both in the same global vendor/ tree so Psalm's own
# autoloader can resolve `Psalm\LaravelPlugin\Plugin` when psalm.xml references it — no project-local
# `psalm-plugin enable` step is possible against an arbitrary read-only target.
RUN COMPOSER_ALLOW_SUPERUSER=1 composer global require --no-interaction --prefer-dist \
        "vimeo/psalm:6.18.0" \
        "psalm/plugin-laravel:v3.16.1" \
        "phpstan/phpstan:^2.2" \
        "larastan/larastan:^3.12" \
        "nikic/php-parser:^5.0" \
    && COMPOSER_ALLOW_SUPERUSER=1 composer global clear-cache

# progpilot: downloaded as a pinned phar + verified sha256 (composer's designsecurity/progpilot package
# does not ship a usable global `bin/progpilot` script, so the phar release is the reliable path, used
# here as the primary path for determinism).
ARG PROGPILOT_VERSION=1.3.0
ARG PROGPILOT_SHA256=e95979fa4a562daffbfb66012f7fab2f4ff47692d16284337a8fc48d5247d203
RUN curl -fsSL -o /usr/local/bin/progpilot.phar \
        "https://github.com/designsecurity/progpilot/releases/download/v${PROGPILOT_VERSION}/progpilot_v${PROGPILOT_VERSION}.phar" \
    && echo "${PROGPILOT_SHA256}  /usr/local/bin/progpilot.phar" | sha256sum -c - \
    && chmod +x /usr/local/bin/progpilot.phar \
    && printf '#!/bin/sh\nexec php /usr/local/bin/progpilot.phar "$@"\n' > /usr/local/bin/progpilot \
    && chmod +x /usr/local/bin/progpilot

# ---------------------------------------------------------------- the sidecar project (dump.php / blade.php)
COPY sidecars/php-index /opt/php-index
RUN cd /opt/php-index \
    && COMPOSER_ALLOW_SUPERUSER=1 composer install --no-interaction --no-dev --prefer-dist --optimize-autoloader \
    && COMPOSER_ALLOW_SUPERUSER=1 composer clear-cache

# ---------------------------------------------------------------- non-root runtime user
RUN useradd -m -u 10001 -s /usr/sbin/nologin sastrike \
    && mkdir -p /out /target \
    && chown -R sastrike:sastrike /opt/php-index /out \
    && chmod o+rx /root \
    && chmod -R a+rX /root/.composer

# ---------------------------------------------------------------- the worker (Docker Compose)
# The same tools, kept running as a service: Sastrike leaves jobs in a shared folder and this image's
# worker.php runs them (see src/sastrike/engine/php/spool.py). /target, /out and /work are links the
# worker points at the current job's folders. It starts as root with a few capabilities only (see
# docker-compose.yml) so that every job can run as a separate user, `sastrike-job`, that cannot touch
# the worker or the queue.
FROM base AS worker
RUN rmdir /target /out \
    && ln -s /run/sastrike/target /target \
    && ln -s /run/sastrike/out /out \
    && ln -s /run/sastrike/work /work \
    && useradd -M -u 10002 -s /usr/sbin/nologin sastrike-job \
    && mkdir -p /php-work /php-composer \
    && chown 10001:10001 /php-work /php-composer
COPY docker/php-tools/worker.php /opt/sastrike-worker/worker.php
WORKDIR /opt/php-index
ENTRYPOINT ["php", "/opt/sastrike-worker/worker.php"]

# ---------------------------------------------------------------- the tools image (default target)
FROM base AS tools
USER sastrike
WORKDIR /opt/php-index

# No ENTRYPOINT / CMD by design — commands are passed explicitly by engine/php/docker.py, e.g.:
#   php /opt/php-index/dump.php --root=/target --files=/out/files.txt --out=/out/dump.jsonl
#   php /opt/php-index/blade.php --root=/target --out=/out
#   psalm --config=/out/psalm.xml --taint-analysis --output-format=sarif --report=/out/psalm.sarif
#   phpstan analyse --configuration=/out/phpstan.neon --error-format=json
#   progpilot --config=/out/progpilot.json /target
