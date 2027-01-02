# Stage 1: Build client and server
FROM node:22.15.0-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json* ./
RUN npm ci

COPY tsconfig.json tsconfig.server.json vite.config.ts ./
COPY src ./src
COPY scripts ./scripts

RUN npm run build && npm run audit:licenses

# Stage 2: Minimal non-root production runtime
FROM node:22.15.0-alpine AS runtime
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=8080
ENV HOST=0.0.0.0
ENV VERDIS_DATA_DIR=/data

RUN addgroup -S verdis && adduser -S -G verdis verdis \
  && mkdir -p /data \
  && chown -R verdis:verdis /data /app

COPY package.json package-lock.json* ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --from=builder --chown=verdis:verdis /app/dist ./dist

USER verdis
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8080/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "dist/server/server/index.js"]
