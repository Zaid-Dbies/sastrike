# Sastrike in one image: the web UI, the Python and JavaScript engines, Opengrep with its pinned rules,
# and the dependency checker. Build and run it with `docker compose up` (see the README).
#
# PHP projects need more: their tools run in a second, locked-down container. That piece is opt-in,
# see docker-compose.php.yml.

FROM node:22-bookworm-slim AS node
FROM docker:28-cli AS dockercli
FROM ghcr.io/astral-sh/uv:0.12.17 AS uv

FROM python:3.12-slim-bookworm

ARG TARGETARCH
# osv-scanner (the dependency checker): official release binaries, each checked against the checksum
# its release publishes. A download that does not match stops the build.
ARG OSV_VERSION=2.6.0
ARG OSV_SHA256_AMD64=ca69b3d3cd08f889a49dc0a383122f71cc528b83803671df5fd874d97485b108
ARG OSV_SHA256_ARM64=2c71403eb443d05891c4f268c3ad771cf4f16e5443463fd7851ef8f454d3c7e4

ENV SASTRIKE_CONTAINER=1 \
    SASTRIKE_DATA_DIR=/data \
    SASTRIKE_HOME=/opt/sastrike-home \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PATH="/app/.venv/bin:${PATH}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git tini \
    && rm -rf /var/lib/apt/lists/*

# Node, for the TypeScript code reader. The Docker client is used only by the PHP add-on.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=uv /uv /usr/local/bin/uv

RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) sum="${OSV_SHA256_AMD64}" ;; \
      arm64) sum="${OSV_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_${TARGETARCH}"; \
    echo "${sum}  /usr/local/bin/osv-scanner" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/osv-scanner

# The same user id the PHP tools container runs as, so both can read each other's files.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin sastrike \
    && mkdir -p /data /opt/sastrike-home \
    && chown sastrike:sastrike /data /opt/sastrike-home

WORKDIR /app
COPY pyproject.toml uv.lock LICENSE ./
RUN uv sync --frozen --no-dev --group engines --no-install-project
COPY src ./src
COPY config ./config
COPY rules ./rules
COPY sidecars ./sidecars
COPY docker/php-tools ./docker/php-tools
RUN uv sync --frozen --no-dev --group engines

USER sastrike
# Opengrep and its rule set, fetched now so a scan needs no download. Both are pinned in the code:
# the binary by checksum, the rules by commit.
RUN python -c "from sastrike.engine.opengrep import install; print(install.ensure_binary()); print(install.ensure_rules())"

VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS -o /dev/null http://127.0.0.1:8765/ || exit 1

ENTRYPOINT ["tini", "--"]
CMD ["sastrike", "ui", "--no-open"]
