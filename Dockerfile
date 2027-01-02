# Keep the tag: without it Dependabot moves the digest to the Debian image, which has no apk.
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS runtime

ENV NODE_ENV=production \
    ISHASTRA_HOST=0.0.0.0 \
    PORT=3000 \
    HOME=/tmp \
    NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates

WORKDIR /app

ARG ISHASTRA_EXTERNAL_SCANNERS=0
COPY scripts/install-scanners.sh /opt/
RUN case "$ISHASTRA_EXTERNAL_SCANNERS" in 1|true|on|yes) sh /opt/install-scanners.sh ;; nuclei) sh /opt/install-scanners.sh nuclei ;; esac

COPY package.json package-lock.json ./
# hadolint ignore=DL3017
RUN apk upgrade --no-cache \
  && npm ci --omit=dev --no-audit --no-fund \
  && rm -rf /root/.npm /tmp/.npm /usr/local/lib/node_modules /opt/yarn* \
       /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg

COPY --chown=node:node server.js firebase-config.json LICENSE NOTICE ./
COPY --chown=node:node bin ./bin
COPY --chown=node:node lib ./lib
COPY --chown=node:node routes ./routes
COPY --chown=node:node e[e] ./ee
COPY --chown=node:node src ./src
COPY --chown=node:node drizzle ./drizzle
COPY --chown=node:node compliance_packs ./compliance_packs
COPY --chown=node:node public ./public
COPY --chown=node:node scripts ./scripts

RUN mkdir /run/ishastra && chown node:node /run/ishastra
USER node

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["sh", "-c", "node scripts/migrate.mjs && exec node --import tsx/esm server.js"]
