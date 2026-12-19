# Airlock CLI Runner image (Airlock invariant 2: product-docs/specs/production/airlock.md § 7).
# Contains ONLY pinned, checksummed infrastructure CLIs + the zero-dependency Node runner (no AI, no app code, no stored creds).
#
# Run it with only what it needs to give each run its own uid, and on an internal address:
#   docker run --cap-drop=ALL --cap-add=CHOWN --cap-add=DAC_OVERRIDE --cap-add=FOWNER --cap-add=KILL \
#     --cap-add=SETUID --cap-add=SETGID --read-only --tmpfs /tmp:rw,nosuid,nodev,size=256m \
#     -e AIRLOCK_RUNNER_TOKEN=... -e AIRLOCK_RUNNER_HOST=<internal address> airlock-runner
FROM node:22-bookworm-slim

# No psql: Postgres targets go through the API's read-only SQL proxy, never a CLI.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    openssh-client \
  && rm -rf /var/lib/apt/lists/*

# Hetzner Cloud CLI (hcloud): exact version, SHA-256 checked per architecture (from the release's checksums.txt).
ARG HCLOUD_VERSION=1.51.0
ARG HCLOUD_SHA256_AMD64=b0582a088284936efdb9103a0db5fa19bdf95dd800c81f5bfd01969493c7e065
ARG HCLOUD_SHA256_ARM64=a9f88af4007e2426553b0a52de5bdec073cd2a1c2df8fb662f8114cc5f8dea73
RUN set -eu; ARCH="$(dpkg --print-architecture)"; \
  case "$ARCH" in \
    amd64) SHA="$HCLOUD_SHA256_AMD64" ;; \
    arm64) SHA="$HCLOUD_SHA256_ARM64" ;; \
    *) echo "unsupported architecture $ARCH" >&2; exit 1 ;; \
  esac; \
  curl -fsSL -o /tmp/hcloud.tar.gz "https://github.com/hetznercloud/cli/releases/download/v${HCLOUD_VERSION}/hcloud-linux-${ARCH}.tar.gz"; \
  echo "${SHA}  /tmp/hcloud.tar.gz" | sha256sum -c -; \
  tar -xzf /tmp/hcloud.tar.gz -C /usr/local/bin hcloud; \
  chmod 0755 /usr/local/bin/hcloud; \
  rm -f /tmp/hcloud.tar.gz

# Cloudflare wrangler: exact version from tools/package-lock.json (every package pinned with its integrity hash),
# installed with `npm ci`; no install scripts run.
WORKDIR /opt/airlock-tools
COPY tools/package.json tools/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force \
  && ln -s /opt/airlock-tools/node_modules/.bin/wrangler /usr/local/bin/wrangler

# curl was only for the build.
RUN apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/airlock-runner
COPY server.mjs ./server.mjs

# The server starts as root only to start each run under its own uid (61000-61063, no login, no passwd entry) in its
# own throwaway home; it refuses to run anything otherwise. Runs never get root.
USER root
ENV PORT=8787
ENV AIRLOCK_RUNNER_HOST=127.0.0.1
EXPOSE 8787
CMD ["node", "/opt/airlock-runner/server.mjs"]
