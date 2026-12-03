# Rule reference

Generated from the rule registry by `scripts/gen_rules_doc.py`. Run `dockaudit explain <ID>` for the same text in
your terminal. CIS references are to the [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker).

Suppress a Dockerfile rule for one instruction with a comment on the line above it
(`# dockaudit:ignore DF004`), for the whole file with `# dockaudit:ignore-file DF005`, or everywhere with
`skip = ["DF005"]` in `.dockaudit.toml`.

## Dockerfile rules

| ID | Rule | Severity | CIS |
|---|---|---|---|
| [`DF001`](#df001) | No USER instruction: container runs as root | high | 4.1 |
| [`DF002`](#df002) | Final USER is root | high | 4.1 |
| [`DF003`](#df003) | Base image uses the latest tag | medium | – |
| [`DF004`](#df004) | Base image not pinned by digest | low | – |
| [`DF005`](#df005) | No HEALTHCHECK | low | 4.6 |
| [`DF006`](#df006) | Secret in ENV or ARG | high | 4.10 |
| [`DF007`](#df007) | Hard-coded credential | critical | 4.10 |
| [`DF008`](#df008) | Sensitive file copied into the image | high | 4.10 |
| [`DF009`](#df009) | ADD downloads a remote file without a checksum | medium | – |
| [`DF010`](#df010) | ADD used instead of COPY | low | 4.9 |
| [`DF011`](#df011) | Remote script piped to a shell | medium | – |
| [`DF012`](#df012) | TLS or signature verification disabled | high | – |
| [`DF013`](#df013) | World-writable permissions | medium | – |
| [`DF014`](#df014) | SSH server in the image | medium | 5.6 |
| [`DF015`](#df015) | sudo used in the image | medium | – |
| [`DF016`](#df016) | Secret deleted in a later layer is still in the image | critical | 4.10 |
| [`DF017`](#df017) | Whole build context copied without a .dockerignore | medium | – |
| [`DF018`](#df018) | Extra package index (dependency confusion) | low | – |

### DF001

**No USER instruction: container runs as root** · **Severity:** high · **CIS Docker Benchmark:** 4.1

The final stage never switches to an unprivileged user, so the container's main process runs as root (UID 0). A compromise of the application then gives the attacker root inside the container, which makes kernel and runtime escapes far more dangerous.

**Fix:** Create a dedicated user and switch to it before CMD/ENTRYPOINT, e.g. `RUN useradd --system --uid 10001 app` then `USER 10001`.

### DF002

**Final USER is root** · **Severity:** high · **CIS Docker Benchmark:** 4.1

The last USER instruction in the final stage switches to root, so the container runs as UID 0. It is common to switch to root to install packages and forget to switch back.

**Fix:** Switch back to an unprivileged user after the steps that need root, e.g. `USER 10001`.

### DF003

**Base image uses the latest tag** · **Severity:** medium

`latest` (or no tag at all) is a moving target: every build can pull a different image, with different packages, a different default user or a new major version. Builds are not reproducible and a compromised or broken upstream push flows straight into your image.

**Fix:** Pin a specific version tag such as `python:3.13-slim`, ideally with a digest (`python:3.13-slim@sha256:...`).

### DF004

**Base image not pinned by digest** · **Severity:** low

Tags can be moved to point at a different image. Pinning the digest guarantees that every build uses exactly the image you reviewed, and protects against a tampered tag in the registry.

**Fix:** Append the digest: `FROM python:3.13-slim@sha256:<digest>` (get it with `docker buildx imagetools inspect python:3.13-slim`) and let Dependabot or Renovate keep it current.

### DF005

**No HEALTHCHECK** · **Severity:** low · **CIS Docker Benchmark:** 4.6

Without a HEALTHCHECK, Docker and Swarm only know whether the process is running, not whether it works. A hung or deadlocked service keeps receiving traffic and is never restarted.

**Fix:** Add a cheap probe, e.g. `HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://localhost:8080/health || exit 1`. (Kubernetes ignores HEALTHCHECK; there, define liveness and readiness probes instead.)

### DF006

**Secret in ENV or ARG** · **Severity:** high · **CIS Docker Benchmark:** 4.10

Values set with ENV are stored in the image config and visible to anyone who can pull the image (`docker inspect`). Build arguments used by a RUN step are recorded in the image history (`docker history`). Neither is a safe place for passwords, tokens or keys.

**Fix:** Pass build-time secrets with BuildKit secret mounts (`RUN --mount=type=secret,id=npm_token ...` and `docker build --secret id=npm_token,env=NPM_TOKEN`) and inject runtime secrets from the orchestrator (Docker/Kubernetes secrets, a vault) instead of baking them into the image.

### DF007

**Hard-coded credential** · **Severity:** critical · **CIS Docker Benchmark:** 4.10

A string matching a known credential format (cloud keys, private keys, API tokens, a password in a URL) appears in the Dockerfile. It is now in version control, in the build cache and, depending on the instruction, in the image itself. Treat it as leaked.

**Fix:** Revoke and rotate the credential, remove it from the Dockerfile (and git history), and pass it at build time with `RUN --mount=type=secret` or at runtime from a secret store.

### DF008

**Sensitive file copied into the image** · **Severity:** high · **CIS Docker Benchmark:** 4.10

COPY/ADD brings a credential file into the final image: SSH keys, `.env`, cloud credentials, package-registry tokens, key stores or `.git`. Anyone who can pull the image can extract it from the layer.

**Fix:** Do not copy credentials into images. Use `RUN --mount=type=secret` for build-time access, mount them at runtime, and add the files to `.dockerignore`.

### DF009

**ADD downloads a remote file without a checksum** · **Severity:** medium

ADD with a URL fetches content at build time without verifying it. A compromised or changed download silently ends up in the image.

**Fix:** Use `ADD --checksum=sha256:<hash> <url> <dest>` (BuildKit), or download with curl and verify with `sha256sum -c` in the same RUN.

### DF010

**ADD used instead of COPY** · **Severity:** low · **CIS Docker Benchmark:** 4.9

ADD has implicit behaviour: it auto-extracts local archives and can fetch URLs. Using it for plain files makes it easy to unpack something unexpected into the image.

**Fix:** Use COPY for local files and directories; keep ADD for the cases that need extraction or a verified remote download.

### DF011

**Remote script piped to a shell** · **Severity:** medium

`curl ... | sh` executes whatever the server returns at build time, with no integrity check. A compromised host, CDN or DNS record gets code execution in your build and a backdoor in the image.

**Fix:** Download the script to a file, verify a pinned checksum or signature, then run it. Better still, install from the distribution's package manager.

### DF012

**TLS or signature verification disabled** · **Severity:** high

The build turns off certificate or package-signature checks. Anyone on the network path (a proxy, a hijacked mirror, a hostile Wi-Fi) can then substitute packages or scripts that run as root in your build.

**Fix:** Remove the flag. If a corporate proxy re-signs TLS, add its CA certificate to the image's trust store instead of disabling verification.

### DF013

**World-writable permissions** · **Severity:** medium

`chmod 777` (or `o+w`) lets any user in the container modify the files, including the application code or scripts that root later executes. It is usually a shortcut around an ownership problem.

**Fix:** Give ownership to the runtime user instead: `COPY --chown=app:app ...` or `chown app:app`, with permissions such as 755 for directories and 644 for files.

### DF014

**SSH server in the image** · **Severity:** medium · **CIS Docker Benchmark:** 5.6

Running sshd inside a container adds a long-lived remote-login service with its own keys and passwords to manage. Use `docker exec` / `kubectl exec` for shell access instead.

**Fix:** Remove openssh-server and `EXPOSE 22`.

### DF015

**sudo used in the image** · **Severity:** medium

sudo in a container is either unnecessary (the build already runs as root) or a privilege-escalation path at runtime. Its TTY and signal behaviour is also unreliable in containers.

**Fix:** Run the privileged step before switching USER, and do not install sudo. If you need to drop privileges at runtime, use `gosu` or `su-exec`.

### DF016

**Secret deleted in a later layer is still in the image** · **Severity:** critical · **CIS Docker Benchmark:** 4.10

A credential file is copied in one instruction and deleted by a later RUN. Every instruction creates a new layer, so the file still exists in the earlier layer and can be recovered with `docker save` and `tar`. Deleting it only hides it.

**Fix:** Never copy the secret. Use `RUN --mount=type=secret,id=key,target=/root/.ssh/id_rsa ...` so it is available for one step and never written to a layer, or do the work in a build stage that is not shipped.

### DF017

**Whole build context copied without a .dockerignore** · **Severity:** medium

`COPY . .` with no `.dockerignore` sends everything in the build context into the image: `.git`, `.env` files, local credentials, editor backups and test data.

**Fix:** Add a `.dockerignore` that excludes at least `.git`, `.env*`, `*.pem`, `*.key` and local config, or copy only the paths the app needs.

### DF018

**Extra package index (dependency confusion)** · **Severity:** low

`pip install --extra-index-url` makes pip pick the highest version from *either* index. An attacker who publishes your internal package name on PyPI with a higher version gets their code installed.

**Fix:** Use `--index-url` pointing at a proxy that serves both internal and public packages, or pin hashes with `--require-hashes`.

## Image rules

| ID | Rule | Severity | CIS |
|---|---|---|---|
| [`IMG001`](#img001) | Image runs as root | high | 4.1 |
| [`IMG002`](#img002) | No HEALTHCHECK in image | low | 4.6 |
| [`IMG003`](#img003) | Image referenced by the latest tag | medium | – |
| [`IMG004`](#img004) | Secret in image environment | high | 4.10 |
| [`IMG005`](#img005) | Secret in build history | high | 4.10 |
| [`IMG006`](#img006) | Credential file in image | high | 4.10 |
| [`IMG007`](#img007) | Secret found in image file | critical | 4.10 |
| [`IMG008`](#img008) | Deleted secret still recoverable from a layer | critical | 4.10 |
| [`IMG009`](#img009) | SSH port exposed | medium | 5.6 |
| [`IMG010`](#img010) | Image is stale | low | – |

### IMG001

**Image runs as root** · **Severity:** high · **CIS Docker Benchmark:** 4.1

The image config has no `User` (or sets root / UID 0), so containers start as root unless the runtime overrides it. A compromised process then has root inside the container.

**Fix:** Add `USER <uid>` to the Dockerfile's final stage, or run with `--user` / `runAsNonRoot` as a stopgap.

### IMG002

**No HEALTHCHECK in image** · **Severity:** low · **CIS Docker Benchmark:** 4.6

The image does not define a health check, so Docker cannot tell a hung container from a healthy one.

**Fix:** Add a `HEALTHCHECK` instruction (or define liveness/readiness probes where Kubernetes runs it).

### IMG003

**Image referenced by the latest tag** · **Severity:** medium

`latest` is mutable: the image you audited today is not necessarily the one that is deployed tomorrow.

**Fix:** Deploy by immutable version tag or, better, by digest (`repo@sha256:...`).

### IMG004

**Secret in image environment** · **Severity:** high · **CIS Docker Benchmark:** 4.10

An environment variable baked into the image config looks like a credential. Anyone who can pull the image can read it with `docker inspect`.

**Fix:** Remove the ENV from the Dockerfile, rotate the credential and inject it at runtime from a secret store.

### IMG005

**Secret in build history** · **Severity:** high · **CIS Docker Benchmark:** 4.10

The image history (`docker history --no-trunc`) records each build step's command line, including build arguments. A secret passed with `--build-arg` or typed into a RUN line is readable by anyone with the image.

**Fix:** Rotate the credential and rebuild using `RUN --mount=type=secret` instead of build args.

### IMG006

**Credential file in image** · **Severity:** high · **CIS Docker Benchmark:** 4.10

A file that is a credential by its nature (SSH private key, `.env`, cloud or registry credentials, a key store, `.git`) is present in the image's final filesystem.

**Fix:** Remove it from the build (and add it to `.dockerignore`), rotate the credential, and mount secrets at build time or runtime instead.

### IMG007

**Secret found in image file** · **Severity:** critical · **CIS Docker Benchmark:** 4.10

A file in the image contains a string that matches a known credential format (cloud keys, private keys, API tokens, a password in a URL).

**Fix:** Rotate the credential, remove it from the image, and load it at runtime from a secret store.

### IMG008

**Deleted secret still recoverable from a layer** · **Severity:** critical · **CIS Docker Benchmark:** 4.10

A credential was added in one layer and deleted or overwritten in a later one. Layers are immutable: the original file is still inside the earlier layer and anyone with the image can extract it with `docker save` and `tar`.

**Fix:** Rotate the credential. Rebuild so the secret never lands in a layer: use `RUN --mount=type=secret`, or a multi-stage build whose final stage copies only the build output. `docker build --squash` is not a fix for images that were already pushed.

### IMG009

**SSH port exposed** · **Severity:** medium · **CIS Docker Benchmark:** 5.6

The image exposes port 22, which usually means an SSH daemon runs inside the container.

**Fix:** Remove sshd and `EXPOSE 22`; use `docker exec` or `kubectl exec` for shell access.

### IMG010

**Image is stale** · **Severity:** low

The image was built a long time ago. Its OS packages and runtimes have almost certainly missed security updates since then.

**Fix:** Rebuild regularly (weekly is common) from an updated base image, and automate it in CI.
