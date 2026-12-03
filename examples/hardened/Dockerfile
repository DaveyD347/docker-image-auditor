# syntax=docker/dockerfile:1.7
# A hardened multi-stage build: dockaudit reports nothing here.

FROM node:22.11-bookworm-slim@sha256:f035ba7ffee18f67200e2eb8018e0f13c954ec16338f264940f701997e3c12da AS build
WORKDIR /src
COPY package.json package-lock.json ./
# The npm token is mounted for this one step and never written to a layer.
RUN --mount=type=secret,id=npm_token,env=NPM_TOKEN \
    npm ci --omit=dev
COPY src/ ./src/

FROM gcr.io/distroless/nodejs22-debian12:nonroot@sha256:13593b7570658e8477de39e2f4a1dd25db2f836d68a0ba771251572d23bb4f8e
WORKDIR /app
COPY --from=build --chown=65532:65532 /src /app
USER 65532:65532
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD ["/nodejs/bin/node", "/app/src/healthcheck.js"]
CMD ["src/server.js"]
