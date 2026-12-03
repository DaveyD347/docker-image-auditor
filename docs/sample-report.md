# dockaudit report

| Target | Kind | 🟣 Critical | 🔴 High | 🟠 Medium | 🔵 Low | ⚪ Info |
|---|---|---:|---:|---:|---:|---:|
| `examples/insecure/Dockerfile` | dockerfile | 3 | 2 | 9 | 2 | 0 |
| `examples/hardened/Dockerfile` | dockerfile | 0 | 0 | 0 | 0 | 0 |
| `acme/demo-api:latest` | image | 7 | 3 | 2 | 2 | 0 |
| `build/demo-hardened.tar` | image | 0 | 0 | 0 | 0 | 0 |

## `examples/insecure/Dockerfile`

**stages:** 1 · **final base:** node

| Severity | Rule | Line | Finding |
|---|---|---|---|
| 🟣 critical | [DF007](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df007) Hard-coded credential | 6 | AWS access key ID in ENV instruction `AKIA************MPLE` |
| 🟣 critical | [DF007](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df007) Hard-coded credential | 6 | password in URL in ENV instruction `s3***********rd` |
| 🟣 critical | [DF016](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df016) Secret deleted in a later layer is still in the image | 15 | COPY id_rsa (SSH private key) is deleted on line 16, but stays recoverable from this instruction's layer |
| 🔴 high | [DF001](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df001) No USER instruction: container runs as root | 3 | final stage (stage 1, FROM node) never sets USER |
| 🔴 high | [DF012](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df012) TLS or signature verification disabled | 6 | Node.js TLS verification disabled `NODE_TLS_REJECT_UNAUTHORIZED=0` |
| 🟠 medium | [DF003](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df003) Base image uses the latest tag | 3 | FROM node has no tag, so it pulls `latest` |
| 🟠 medium | [DF006](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df006) Secret in ENV or ARG | 5 | build argument `NPM_TOKEN` looks like a secret; build args used by RUN are recorded in the image history |
| 🟠 medium | [DF011](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df011) Remote script piped to a shell | 10 | RUN pipes a downloaded script straight into an interpreter `curl -fsSL https://deb.nodesource.com/setup_22.x \| bash` |
| 🟠 medium | [DF014](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df014) SSH server in the image | 10 | RUN installs an SSH server |
| 🟠 medium | [DF015](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df015) sudo used in the image | 10 | RUN uses or installs sudo |
| 🟠 medium | [DF017](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df017) Whole build context copied without a .dockerignore | 14 | COPY . copies the whole build context and there is no .dockerignore |
| 🟠 medium | [DF009](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df009) ADD downloads a remote file without a checksum | 20 | ADD https://example.com/tools/healthcheck.sh is not verified with --checksum |
| 🟠 medium | [DF013](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df013) World-writable permissions | 22 | chmod 777 makes files world-writable |
| 🟠 medium | [DF014](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df014) SSH server in the image | 24 | EXPOSE 22 publishes an SSH port |
| 🔵 low | [DF005](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df005) No HEALTHCHECK | 3 | final stage (stage 1) defines no HEALTHCHECK |
| 🔵 low | [DF010](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#df010) ADD used instead of COPY | 21 | ADD config.json copies local files; use COPY |

<details><summary>How to fix</summary>

- **DF007 Hard-coded credential:** Revoke and rotate the credential, remove it from the Dockerfile (and git history), and pass it at build time with `RUN --mount=type=secret` or at runtime from a secret store.
- **DF016 Secret deleted in a later layer is still in the image:** Never copy the secret. Use `RUN --mount=type=secret,id=key,target=/root/.ssh/id_rsa ...` so it is available for one step and never written to a layer, or do the work in a build stage that is not shipped.
- **DF001 No USER instruction: container runs as root:** Create a dedicated user and switch to it before CMD/ENTRYPOINT, e.g. `RUN useradd --system --uid 10001 app` then `USER 10001`.
- **DF012 TLS or signature verification disabled:** Remove the flag. If a corporate proxy re-signs TLS, add its CA certificate to the image's trust store instead of disabling verification.
- **DF003 Base image uses the latest tag:** Pin a specific version tag such as `python:3.13-slim`, ideally with a digest (`python:3.13-slim@sha256:...`).
- **DF006 Secret in ENV or ARG:** Pass build-time secrets with BuildKit secret mounts (`RUN --mount=type=secret,id=npm_token ...` and `docker build --secret id=npm_token,env=NPM_TOKEN`) and inject runtime secrets from the orchestrator (Docker/Kubernetes secrets, a vault) instead of baking them into the image.
- **DF011 Remote script piped to a shell:** Download the script to a file, verify a pinned checksum or signature, then run it. Better still, install from the distribution's package manager.
- **DF014 SSH server in the image:** Remove openssh-server and `EXPOSE 22`.
- **DF015 sudo used in the image:** Run the privileged step before switching USER, and do not install sudo. If you need to drop privileges at runtime, use `gosu` or `su-exec`.
- **DF017 Whole build context copied without a .dockerignore:** Add a `.dockerignore` that excludes at least `.git`, `.env*`, `*.pem`, `*.key` and local config, or copy only the paths the app needs.
- **DF009 ADD downloads a remote file without a checksum:** Use `ADD --checksum=sha256:<hash> <url> <dest>` (BuildKit), or download with curl and verify with `sha256sum -c` in the same RUN.
- **DF013 World-writable permissions:** Give ownership to the runtime user instead: `COPY --chown=app:app ...` or `chown app:app`, with permissions such as 755 for directories and 644 for files.
- **DF005 No HEALTHCHECK:** Add a cheap probe, e.g. `HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://localhost:8080/health || exit 1`. (Kubernetes ignores HEALTHCHECK; there, define liveness and readiness probes instead.)
- **DF010 ADD used instead of COPY:** Use COPY for local files and directories; keep ADD for the cases that need extraction or a verified remote download.

</details>

## `examples/hardened/Dockerfile`

**stages:** 2 · **final base:** gcr.io/distroless/nodejs22-debian12:nonroot@sha256:13593b7570658e8477de39e2f4a1dd25db2f836d68a0ba771251572d23bb4f8e

✅ No findings.

## `acme/demo-api:latest`

**platform:** linux/amd64 · **layers:** 5 · **user:** (none: root) · **created:** 2025-03-02T09:14:00Z · **source:** docker-archive · **files scanned:** 11 of 13

| Severity | Rule | Path | Finding |
|---|---|---|---|
| 🟣 critical | [IMG004](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img004) Secret in image environment |  | ENV DATABASE_URL contains a password in URL `DATABASE_URL=wXHA**********BOTi` |
| 🟣 critical | [IMG005](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img005) Secret in build history |  | history step 4 contains a password in URL `wXHA**********BOTi` |
| 🟣 critical | [IMG005](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img005) Secret in build history |  | history step 8 contains an npm token `npm_********************************Rgzj` |
| 🟣 critical | [IMG007](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img007) Secret found in image file | `/app/.env` | /app/.env is a dotenv file containing a GitHub token (from layer 2/5 (COPY . . # buildkit)) `ghp_********************************1e16, wXHA**********BOTi` |
| 🟣 critical | [IMG007](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img007) Secret found in image file | `/app/.npmrc` | /app/.npmrc is an npm config file containing an npm token (from layer 4/5 (RUN \|1 NPM_TOKEN=npm_********************************Rgzj /bin/sh -c …)) `npm_********************************Rgzj` |
| 🟣 critical | [IMG007](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img007) Secret found in image file | `/root/.aws/credentials` | /root/.aws/credentials is an AWS credentials file containing an AWS access key ID (from layer 5/5 (RUN /bin/sh -c mkdir -p /root/.aws && printf ... > /root/.aws/credent…)) `AKIA************VCWW, OyNj********************************sxQI` |
| 🟣 critical | [IMG008](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img008) Deleted secret still recoverable from a layer | `/root/.ssh/id_rsa` | /root/.ssh/id_rsa (SSH private key) was added in layer 3/5 (COPY id_rsa /root/.ssh/id_rsa # buildkit) and deleted in layer 4, but is still in the earlier layer `-----BEGIN OPENSSH PRIVATE KEY-----` |
| 🔴 high | [IMG001](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img001) Image runs as root |  | image config has no User; containers run as root |
| 🔴 high | [IMG004](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img004) Secret in image environment |  | ENV API_SECRET looks like a credential `API_SECRET=iTOB**********AHXw` |
| 🔴 high | [IMG006](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img006) Credential file in image | `/app/.git/config` | /app/.git/config: git repository metadata (from layer 2/5 (COPY . . # buildkit)) |
| 🟠 medium | [IMG003](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img003) Image referenced by the latest tag |  | acme/demo-api:latest uses the latest tag |
| 🟠 medium | [IMG009](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img009) SSH port exposed |  | image exposes 22/tcp |
| 🔵 low | [IMG002](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img002) No HEALTHCHECK in image |  | image defines no HEALTHCHECK |
| 🔵 low | [IMG010](https://github.com/DaveyD347/docker-image-auditor/blob/main/docs/rules.md#img010) Image is stale |  | image was built 640 days ago (2025-03-02) |

<details><summary>How to fix</summary>

- **IMG004 Secret in image environment:** Remove the ENV from the Dockerfile, rotate the credential and inject it at runtime from a secret store.
- **IMG005 Secret in build history:** Rotate the credential and rebuild using `RUN --mount=type=secret` instead of build args.
- **IMG007 Secret found in image file:** Rotate the credential, remove it from the image, and load it at runtime from a secret store.
- **IMG008 Deleted secret still recoverable from a layer:** Rotate the credential. Rebuild so the secret never lands in a layer: use `RUN --mount=type=secret`, or a multi-stage build whose final stage copies only the build output. `docker build --squash` is not a fix for images that were already pushed.
- **IMG001 Image runs as root:** Add `USER <uid>` to the Dockerfile's final stage, or run with `--user` / `runAsNonRoot` as a stopgap.
- **IMG006 Credential file in image:** Remove it from the build (and add it to `.dockerignore`), rotate the credential, and mount secrets at build time or runtime instead.
- **IMG003 Image referenced by the latest tag:** Deploy by immutable version tag or, better, by digest (`repo@sha256:...`).
- **IMG009 SSH port exposed:** Remove sshd and `EXPOSE 22`; use `docker exec` or `kubectl exec` for shell access.
- **IMG002 No HEALTHCHECK in image:** Add a `HEALTHCHECK` instruction (or define liveness/readiness probes where Kubernetes runs it).
- **IMG010 Image is stale:** Rebuild regularly (weekly is common) from an updated base image, and automate it in CI.

</details>

## `build/demo-hardened.tar`

**platform:** linux/amd64 · **layers:** 2 · **user:** 65532:65532 · **created:** 2026-11-30T12:00:00Z · **source:** oci-layout · **digest:** sha256:5f3dabb5b4f8c6b513a96d41663b12aeebfedb1fe75c6f339cab66d626a5a5b4 · **files scanned:** 5 of 7

✅ No findings.
