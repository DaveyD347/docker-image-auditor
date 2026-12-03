# docker-image-auditor

[![CI](https://github.com/DaveyD347/docker-image-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/DaveyD347/docker-image-auditor/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

**`dockaudit`** finds the security mistakes that end up in container images: containers that **run as root**, base images on the **`latest` tag**, **secrets left in image layers** (including ones a later step "deleted"), **missing health checks**, and a dozen more. It audits both sides of the build:

- **Dockerfiles**, statically, with line numbers, before anything is built.
- **Built images**, from a `docker save` tarball, an OCI layout, the local Docker daemon or straight from a registry. No Docker daemon is needed.

![dockaudit output](docs/screenshot.png)

- **28 rules** (18 Dockerfile, 10 image), mapped to the [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker) where one applies ([rule reference](docs/rules.md))
- **Layer forensics.** Walks every layer in order and tracks whiteouts and overwrites, so a key that was `COPY`'d in one layer and `rm`'d in the next is reported as *still recoverable*, along with the build step that added it
- **Secret detection that stays quiet.** High-signal patterns (AWS keys, private key blocks, GitHub/GitLab/Slack/Stripe/npm/PyPI tokens, passwords in URLs...) plus credential files (`.env`, `id_rsa`, `.aws/credentials`, `.npmrc`, `.git`...). Tuned against official images: `python`, `node`, `nginx`, `postgres` and `distroless` produce no false secret findings. Matches are always redacted
- **Daemon-free registry pulls.** Speaks the OCI distribution API itself: anonymous or basic-auth tokens, multi-arch indexes with `--platform`, sha256 verification of every blob, and auth headers are never forwarded to CDN redirects
- **A real Dockerfile parser.** Parser directives, `escape=`` ` ``, continuations with interleaved comments, heredocs, exec form, `--flags`, multi-stage builds and `ARG` expansion in `FROM`. Rules only judge the stages that actually ship
- **Four output formats:** coloured text, JSON, SARIF 2.1.0 (GitHub code scanning) and Markdown, plus GitHub annotations, job summary and step outputs
- **Zero runtime dependencies.** Pure Python standard library

## Quick start

```bash
pip install git+https://github.com/DaveyD347/docker-image-auditor

dockaudit .                           # lint every Dockerfile under the current directory
dockaudit image myapp:1.4             # audit a built image (local daemon, else the registry)
dockaudit image --remote nginx:1.27   # pull from the registry, no Docker needed
dockaudit image build/app.tar         # docker save output or an OCI layout
```

Try it on the bundled examples without building anything:

```bash
git clone https://github.com/DaveyD347/docker-image-auditor && cd docker-image-auditor
pip install .
dockaudit examples/                      # an insecure and a hardened Dockerfile
python examples/build_demo_images.py     # writes build/demo-leaky.tar and build/demo-hardened.tar
dockaudit image build/demo-leaky.tar
```

The leaky demo image is what `examples/insecure/Dockerfile` would produce. Highlights from its report:

```text
Image: acme/demo-api:latest
  platform: linux/amd64 · layers: 5 · user: (none: root) · files scanned: 11 of 13
  CRITICAL IMG008 Deleted secret still recoverable from a layer
      /root/.ssh/id_rsa (SSH private key) was added in layer 3/5 (COPY id_rsa /root/.ssh/id_rsa)
      and deleted in layer 4, but is still in the earlier layer
      evidence: -----BEGIN OPENSSH PRIVATE KEY-----
  CRITICAL IMG005 Secret in build history
      history step 8 contains an npm token
      evidence: npm_********************************Rgzj
  CRITICAL IMG007 Secret found in image file
      /app/.env is a dotenv file containing a GitHub token (from layer 2/5 (COPY . .))
  HIGH     IMG001 Image runs as root
  ...
  14 finding(s): 7 critical, 3 high, 2 medium, 2 low
```

Full sample output: [text](docs/sample-output.txt) · [Markdown](docs/sample-report.md) · [JSON](docs/sample-report.json) · [SARIF](docs/sample-report.sarif).

And on real images pulled from Docker Hub, it surfaces what official images leave to you:

```text
$ dockaudit image --remote python:3.13-slim -q
Image: python:3.13-slim
  platform: linux/amd64 · layers: 4 · user: (none: root) · files scanned: 3114 of 4473
  HIGH     IMG001 Image runs as root
  LOW      IMG002 No HEALTHCHECK in image
```

## What it checks

### Dockerfiles

| ID | Check | Severity | CIS |
|---|---|---|---|
| `DF001` | No `USER` instruction: container runs as root | high | 4.1 |
| `DF002` | Final `USER` is root | high | 4.1 |
| `DF003` | Base image uses the `latest` tag (or no tag) | medium | – |
| `DF004` | Base image not pinned by digest | low | – |
| `DF005` | No `HEALTHCHECK` (or `HEALTHCHECK NONE`) | low | 4.6 |
| `DF006` | Secret in `ENV` or `ARG` | high | 4.10 |
| `DF007` | Hard-coded credential anywhere in the file | critical | 4.10 |
| `DF008` | Sensitive file copied into the image | high | 4.10 |
| `DF009` | `ADD <url>` without `--checksum` | medium | – |
| `DF010` | `ADD` used instead of `COPY` | low | 4.9 |
| `DF011` | Remote script piped to a shell (`curl \| sh`) | medium | – |
| `DF012` | TLS or package-signature verification disabled | high | – |
| `DF013` | World-writable permissions (`chmod 777`) | medium | – |
| `DF014` | SSH server in the image | medium | 5.6 |
| `DF015` | `sudo` used in the image | medium | – |
| `DF016` | Secret deleted in a later layer is still in the image | critical | 4.10 |
| `DF017` | Whole build context copied without a `.dockerignore` | medium | – |
| `DF018` | `pip --extra-index-url` (dependency confusion) | low | – |

### Images

| ID | Check | Severity | CIS |
|---|---|---|---|
| `IMG001` | Image runs as root | high | 4.1 |
| `IMG002` | No `HEALTHCHECK` | low | 4.6 |
| `IMG003` | Referenced by the `latest` tag | medium | – |
| `IMG004` | Secret in the image environment | high / critical | 4.10 |
| `IMG005` | Secret in the build history (`--build-arg`, RUN lines) | high / critical | 4.10 |
| `IMG006` | Credential file in the final filesystem | high | 4.10 |
| `IMG007` | Secret found inside a file | critical | 4.10 |
| `IMG008` | Deleted or overwritten secret still recoverable from a lower layer | critical | 4.10 |
| `IMG009` | SSH port exposed | medium | 5.6 |
| `IMG010` | Image is stale (built more than 180 days ago) | low | – |

Run `dockaudit rules` for the list, or `dockaudit explain IMG008` for the reasoning and the fix.

### Why both?

The Dockerfile tells you what was *intended*; the image tells you what actually *shipped*. A Dockerfile lint can't see that `COPY . .` picked up a stray `.env`, that a base image you trusted runs as root, or that a token passed with `--build-arg` is sitting in `docker history`. An image audit can't tell you which line to fix. Running both closes the gap.

## How the layer audit works

An image is a stack of tar archives. Deleting a file in a later layer adds a *whiteout* marker (`.wh.<name>`) that hides it from the running container, but the bytes are still in the earlier layer, and anyone who can `docker pull` the image can read them:

```bash
docker save acme/demo-api:latest | tar -x -O <layer>/layer.tar | tar -x root/.ssh/id_rsa
```

`dockaudit image` streams each layer in order (never extracting to disk) and:

1. checks every regular file's path against known credential files, and scans files up to 1 MiB (skipping binaries) for secret patterns,
2. records each hit with the layer and build step that introduced it,
3. replays the whiteouts, opaque-directory markers (`.wh..wh..opq`) and overwrites from later layers, and
4. reports hits that survive as `IMG006`/`IMG007`, and hits that were hidden as `IMG008`, because hiding is not removing.

Documentation, man pages and test fixtures inside packages (`*/tests/*`, `/usr/share/doc/*`...) are skipped by default; add your own with `allow-paths`.

## Image sources

| Target | How it's read |
|---|---|
| `build/app.tar` | `docker save` archive (classic or Docker 25+ OCI-style), or an OCI layout tarball |
| `build/oci-dir/` | OCI layout directory (e.g. `skopeo copy ... oci:build/oci-dir`, `crane`, `buildx --output type=oci`) |
| `myapp:1.4` | `docker image save` from the local daemon if it has the image, otherwise pulled from the registry |
| `--remote ghcr.io/org/app:1.4` | Always pulled from the registry, no daemon involved |
| `--docker myapp:1.4` | Always read from the local daemon |

For multi-arch images, choose the platform with `--platform linux/arm64` (default `linux/amd64`). For private registries set `DOCKAUDIT_REGISTRY_USER` and `DOCKAUDIT_REGISTRY_PASSWORD` (a personal access token works for GHCR and Docker Hub). Layers can be uncompressed or gzip; zstd layers need Python 3.14+.

## In CI

```yaml
- run: pip install git+https://github.com/DaveyD347/docker-image-auditor
- run: dockaudit file . --fail-on high --sarif-file dockerfile.sarif
- run: docker build -t app:${{ github.sha }} .
- run: dockaudit image app:${{ github.sha }} --fail-on critical
```

On GitHub Actions (`GITHUB_ACTIONS=true`, or `--github` anywhere) findings become inline annotations on the Dockerfile lines, a Markdown table is appended to the job summary, and `findings`, `critical`, `high`, `medium`, `low` and `info` are written as step outputs. A complete workflow with SARIF upload to the Security tab is in [`docs/example-workflow.yml`](docs/example-workflow.yml).

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings at or above it, `2` usage, parse or image-read error.

## Configuration

**Per instruction**, put a comment on the line above:

```dockerfile
# dockaudit:ignore DF004   (base image is pinned by Renovate in a separate file)
FROM python:3.13-slim
```

**Per file**: `# dockaudit:ignore-file DF005` anywhere in the Dockerfile.

**Per repository**: a `.dockaudit.toml` (found by walking up from the scanned path; see [`.dockaudit.example.toml`](.dockaudit.example.toml)):

```toml
skip = ["DF004"]
fail-on = "medium"

[severity]
DF005 = "medium"

[image]
max-age-days = 90
allow-paths = ["/app/test-certs/*"]
```

Command-line options override the file: `--skip`, `--only`, `--fail-on`, `--build-arg KEY=VALUE` (for `ARG`s used in `FROM`), `--context DIR`, `--exclude GLOB`, `--max-age-days N`, `--no-layers`, `--no-config`.

## Design notes

- **Only shipped stages are judged** for root users, health checks and secrets in `ENV`/`COPY`. A builder stage that uses an `.npmrc` and is then discarded is the *right* way to do it, so `dockaudit` follows the final stage's `FROM` chain instead of flagging every stage. Hard-coded credentials (`DF007`) are reported in any stage because they are in your git history regardless.
- **Known non-root bases** (`*:nonroot` distroless, Chainguard, Bitnami) don't trigger `DF001`.
- **Secrets never reach the report in full.** Evidence is redacted to the first and last few characters, and build-step labels are scrubbed too, so reports and SARIF files are safe to upload.
- **No fake secrets in this repository.** The tests and demo images assemble credential-shaped strings at run time, so the repo itself stays clean for secret scanners and push protection.

## Development

```bash
pip install -e ".[dev]"
pytest                       # 288 tests: parser, every rule, image formats, registry protocol, CLI
ruff check . && ruff format --check .
python scripts/gen_rules_doc.py && python scripts/gen_samples.py   # refresh docs/
```

The registry client is tested against an in-process fake registry (bearer-token auth, multi-arch index, CDN redirects, tampered blobs). CI also builds a real image with Docker and audits it through the daemon, and pulls one from Docker Hub.

Related: [k8s-security-linter](https://github.com/DaveyD347/k8s-security-linter) applies the same idea to Kubernetes manifests and Helm charts.

## License

[MIT](LICENSE)
