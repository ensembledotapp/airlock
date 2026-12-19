# syntax=docker/dockerfile:1
FROM node:22-slim AS builder
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages ./packages
RUN pnpm install --frozen-lockfile
RUN pnpm build

FROM node:22-slim AS runtime
WORKDIR /app
RUN groupadd -r airlock && useradd -r -g airlock airlock \
  && mkdir -p /data && chown airlock:airlock /data
COPY --from=builder /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages ./packages
USER airlock
ENV NODE_ENV=production \
    AIRLOCK_HOST=0.0.0.0 \
    AIRLOCK_PORT=7440 \
    AIRLOCK_DB_PATH=/data/airlock.db \
    AIRLOCK_TELEMETRY_DB_PATH=/data/telemetry.db
EXPOSE 7440
ENTRYPOINT ["node", "packages/cli/dist/index.js", "serve"]
