# Production container image for IshAstra (Node.js 22 / Express 5)
FROM node:22-alpine AS runtime

# The container's file system is read-only except /tmp, where nuclei keeps its settings
ENV NODE_ENV=production \
    PORT=3000 \
    HOME=/tmp \
    NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates

WORKDIR /app

# Build with ISHASTRA_EXTERNAL_SCANNERS=1 to include nmap, nuclei, nikto and sqlmap, or with nuclei to include only that
ARG ISHASTRA_EXTERNAL_SCANNERS=0
COPY scripts/install-scanners.sh /opt/
RUN case "$ISHASTRA_EXTERNAL_SCANNERS" in 1|true|on|yes) sh /opt/install-scanners.sh ;; nuclei) sh /opt/install-scanners.sh nuclei ;; esac

# Install production dependencies deterministically from package-lock.json, with the security fixes that
# are newer than the base image. npm and yarn go: nothing uses them later, and they have weaknesses of their own.
COPY package.json package-lock.json ./
# hadolint ignore=DL3017
RUN apk upgrade --no-cache \
  && npm ci --omit=dev --no-audit --no-fund \
  && rm -rf /root/.npm /tmp/.npm /usr/local/lib/node_modules /opt/yarn* \
       /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg

# Copy application source
COPY --chown=node:node server.js firebase-config.json LICENSE NOTICE ./
COPY --chown=node:node bin ./bin
COPY --chown=node:node lib ./lib
COPY --chown=node:node routes ./routes
# Enterprise edition, off by default. The pattern lets the build work without this folder.
COPY --chown=node:node e[e] ./ee
COPY --chown=node:node src ./src
COPY --chown=node:node drizzle ./drizzle
COPY --chown=node:node compliance_packs ./compliance_packs
COPY --chown=node:node public ./public
COPY --chown=node:node scripts ./scripts

USER node

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["sh", "-c", "node scripts/migrate.mjs && exec node --import tsx/esm server.js"]
