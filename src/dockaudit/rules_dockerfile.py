"""Dockerfile rules (DF0xx).

Each check receives a :class:`DockerfileContext` and yields :class:`Hit`
tuples. The engine turns hits into findings and applies suppressions.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from .dockerfile import Dockerfile, Instruction, Stage, parse_assignments, split_image_ref
from .model import REGISTRY, Rule, Severity
from .secrets import find_secrets, is_secret_name, sensitive_copy_source


@dataclass
class DockerfileContext:
    df: Dockerfile
    context_dir: Path | None


@dataclass
class Hit:
    line: int | None
    message: str
    evidence: str | None = None
    severity: Severity | None = None
    instruction: Instruction | None = None


def rule(id: str, title: str, severity: Severity, description: str, fix: str, cis: str | None = None):
    return REGISTRY.register(Rule(id, title, severity, description, fix, cis, kind="dockerfile"))


ROOT_USERS = {"root", "0", "root:root", "0:0", "root:0", "0:root"}

# Base images that are known to default to a non-root user.
_NONROOT_HINTS = ("nonroot", "rootless")
_NONROOT_PREFIXES = ("cgr.dev/chainguard/", "bitnami/", "docker.io/bitnami/")


def _shipped_instructions(ctx: DockerfileContext, keyword: str | None = None) -> Iterator[tuple[Stage, Instruction]]:
    for stage in ctx.df.shipped():
        for ins in stage.instructions:
            if keyword is None or ins.keyword == keyword:
                yield stage, ins


def _run_text(ins: Instruction) -> str:
    js = ins.json_args
    return " ".join(js) if js is not None else ins.text


def _short(text: str, limit: int = 90) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --------------------------------------------------------------------------- user


@rule(
    "DF001",
    "No USER instruction: container runs as root",
    Severity.HIGH,
    "The final stage never switches to an unprivileged user, so the container's main process runs as "
    "root (UID 0). A compromise of the application then gives the attacker root inside the container, "
    "which makes kernel and runtime escapes far more dangerous.",
    "Create a dedicated user and switch to it before CMD/ENTRYPOINT, e.g. "
    "`RUN useradd --system --uid 10001 app` then `USER 10001`.",
    cis="4.1",
)
def check_no_user(ctx: DockerfileContext) -> Iterator[Hit]:
    final = ctx.df.final
    if final is None:
        return
    if any(ins.keyword == "USER" for _, ins in _shipped_instructions(ctx)):
        return
    base = ctx.df.lineage(final)[0].base.lower()
    if any(h in base for h in _NONROOT_HINTS) or (
        base.startswith(_NONROOT_PREFIXES) and split_image_ref(base)[1] not in ("dev", "latest-dev")
    ):
        return
    yield Hit(final.line, f"final stage ({final.label}, FROM {final.base or final.base_raw}) never sets USER")


@rule(
    "DF002",
    "Final USER is root",
    Severity.HIGH,
    "The last USER instruction in the final stage switches to root, so the container runs as UID 0. It is "
    "common to switch to root to install packages and forget to switch back.",
    "Switch back to an unprivileged user after the steps that need root, e.g. `USER 10001`.",
    cis="4.1",
)
def check_root_user(ctx: DockerfileContext) -> Iterator[Hit]:
    last = None
    for _, ins in _shipped_instructions(ctx, "USER"):
        last = ins
    if last is not None and last.args.strip().lower() in ROOT_USERS:
        yield Hit(last.line, f"last USER is `{last.args.strip()}`", instruction=last)


# --------------------------------------------------------------------- base image


def _external_stages(ctx: DockerfileContext) -> Iterator[Stage]:
    for stage in ctx.df.stages:
        if stage.parent is not None or stage.unresolved or stage.base.lower() == "scratch":
            continue
        yield stage


def _uses_latest(stage: Stage) -> str | None:
    _, tag, digest = split_image_ref(stage.base)
    if digest:
        return None
    if tag is None:
        return f"FROM {stage.base} has no tag, so it pulls `latest`"
    if tag.lower() == "latest":
        return f"FROM {stage.base} uses the mutable `latest` tag"
    return None


@rule(
    "DF003",
    "Base image uses the latest tag",
    Severity.MEDIUM,
    "`latest` (or no tag at all) is a moving target: every build can pull a different image, with "
    "different packages, a different default user or a new major version. Builds are not reproducible and "
    "a compromised or broken upstream push flows straight into your image.",
    "Pin a specific version tag such as `python:3.13-slim`, ideally with a digest (`python:3.13-slim@sha256:...`).",
)
def check_latest(ctx: DockerfileContext) -> Iterator[Hit]:
    for stage in _external_stages(ctx):
        msg = _uses_latest(stage)
        if msg:
            yield Hit(stage.line, msg, instruction=stage.from_instruction)


@rule(
    "DF004",
    "Base image not pinned by digest",
    Severity.LOW,
    "Tags can be moved to point at a different image. Pinning the digest guarantees that every build uses "
    "exactly the image you reviewed, and protects against a tampered tag in the registry.",
    "Append the digest: `FROM python:3.13-slim@sha256:<digest>` (get it with "
    "`docker buildx imagetools inspect python:3.13-slim`) and let Dependabot or Renovate keep it current.",
)
def check_digest(ctx: DockerfileContext) -> Iterator[Hit]:
    for stage in _external_stages(ctx):
        if _uses_latest(stage):
            continue  # DF003 already covers it
        if split_image_ref(stage.base)[2] is None:
            yield Hit(stage.line, f"FROM {stage.base} is not pinned by digest", instruction=stage.from_instruction)


# -------------------------------------------------------------------- healthcheck


@rule(
    "DF005",
    "No HEALTHCHECK",
    Severity.LOW,
    "Without a HEALTHCHECK, Docker and Swarm only know whether the process is running, not whether it "
    "works. A hung or deadlocked service keeps receiving traffic and is never restarted.",
    "Add a cheap probe, e.g. `HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://localhost:8080/health "
    "|| exit 1`. (Kubernetes ignores HEALTHCHECK; there, define liveness and readiness probes instead.)",
    cis="4.6",
)
def check_healthcheck(ctx: DockerfileContext) -> Iterator[Hit]:
    final = ctx.df.final
    if final is None:
        return
    last = None
    for _, ins in _shipped_instructions(ctx, "HEALTHCHECK"):
        last = ins
    if last is None:
        yield Hit(final.line, f"final stage ({final.label}) defines no HEALTHCHECK")
    elif last.args.strip().upper() == "NONE":
        yield Hit(last.line, "HEALTHCHECK NONE disables the base image's health check", instruction=last)


# ------------------------------------------------------------------------ secrets


@rule(
    "DF006",
    "Secret in ENV or ARG",
    Severity.HIGH,
    "Values set with ENV are stored in the image config and visible to anyone who can pull the image "
    "(`docker inspect`). Build arguments used by a RUN step are recorded in the image history "
    "(`docker history`). Neither is a safe place for passwords, tokens or keys.",
    "Pass build-time secrets with BuildKit secret mounts (`RUN --mount=type=secret,id=npm_token ...` and "
    "`docker build --secret id=npm_token,env=NPM_TOKEN`) and inject runtime secrets from the orchestrator "
    "(Docker/Kubernetes secrets, a vault) instead of baking them into the image.",
    cis="4.10",
)
def check_secret_env(ctx: DockerfileContext) -> Iterator[Hit]:
    for _, ins in _shipped_instructions(ctx):
        if ins.keyword not in ("ENV", "ARG"):
            continue
        for name, value in parse_assignments(ins.args, allow_bare=ins.keyword == "ARG"):
            if not is_secret_name(name):
                continue
            if ins.keyword == "ARG" and not value:
                yield Hit(
                    ins.line,
                    f"build argument `{name}` looks like a secret; build args used by RUN are recorded in the "
                    "image history",
                    severity=Severity.MEDIUM,
                    instruction=ins,
                )
                continue
            if not value:
                continue
            if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", value):
                yield Hit(
                    ins.line,
                    f"ENV `{name}` copies the build argument {value} into the image config",
                    instruction=ins,
                )
            else:
                where = "image config" if ins.keyword == "ENV" else "Dockerfile and image history"
                yield Hit(
                    ins.line,
                    f"{ins.keyword} `{name}` sets a hard-coded value in the {where}",
                    evidence=f"{name}={_redact_value(value)}",
                    instruction=ins,
                )


def _redact_value(value: str) -> str:
    from .secrets import redact

    return redact(value)


@rule(
    "DF007",
    "Hard-coded credential",
    Severity.CRITICAL,
    "A string matching a known credential format (cloud keys, private keys, API tokens, a password in a "
    "URL) appears in the Dockerfile. It is now in version control, in the build cache and, depending on "
    "the instruction, in the image itself. Treat it as leaked.",
    "Revoke and rotate the credential, remove it from the Dockerfile (and git history), and pass it at "
    "build time with `RUN --mount=type=secret` or at runtime from a secret store.",
    cis="4.10",
)
def check_hardcoded(ctx: DockerfileContext) -> Iterator[Hit]:
    for ins in ctx.df.instructions():
        for m in find_secrets(ins.text):
            yield Hit(ins.line, f"{m.kind} in {ins.keyword} instruction", evidence=m.redacted, instruction=ins)


def _copy_sources(ins: Instruction) -> list[str]:
    words = ins.words()
    if len(words) < 2:
        return []
    return [w for w in words[:-1] if not w.startswith("<<")]


@rule(
    "DF008",
    "Sensitive file copied into the image",
    Severity.HIGH,
    "COPY/ADD brings a credential file into the final image: SSH keys, `.env`, cloud credentials, "
    "package-registry tokens, key stores or `.git`. Anyone who can pull the image can extract it from the "
    "layer.",
    "Do not copy credentials into images. Use `RUN --mount=type=secret` for build-time access, mount them "
    "at runtime, and add the files to `.dockerignore`.",
    cis="4.10",
)
def check_sensitive_copy(ctx: DockerfileContext) -> Iterator[Hit]:
    for stage, ins in _shipped_instructions(ctx):
        if ins.keyword not in ("COPY", "ADD"):
            continue
        for src in _copy_sources(ins):
            kind = sensitive_copy_source(src)
            if kind and not _removed_later(ctx, stage, ins, src):
                yield Hit(ins.line, f"{ins.keyword} {src} puts a {kind} in the image", instruction=ins)


def _removed_later(ctx: DockerfileContext, stage: Stage, copy: Instruction, src: str) -> Instruction | None:
    base = src.rstrip("/").rsplit("/", 1)[-1]
    if not base or "*" in base:
        return None
    rm = re.compile(r"\brm\b[^;&|\n]*" + re.escape(base) + r"(?![A-Za-z0-9_.-])")
    seen = False
    for st in ctx.df.lineage(stage) if stage is ctx.df.final else ctx.df.shipped():
        for ins in st.instructions:
            if ins is copy:
                seen = True
                continue
            if seen and ins.keyword == "RUN" and rm.search(_run_text(ins)):
                return ins
    return None


@rule(
    "DF016",
    "Secret deleted in a later layer is still in the image",
    Severity.CRITICAL,
    "A credential file is copied in one instruction and deleted by a later RUN. Every instruction creates a "
    "new layer, so the file still exists in the earlier layer and can be recovered with `docker save` and "
    "`tar`. Deleting it only hides it.",
    "Never copy the secret. Use `RUN --mount=type=secret,id=key,target=/root/.ssh/id_rsa ...` so it is "
    "available for one step and never written to a layer, or do the work in a build stage that is not "
    "shipped.",
    cis="4.10",
)
def check_deleted_secret(ctx: DockerfileContext) -> Iterator[Hit]:
    for stage, ins in _shipped_instructions(ctx):
        if ins.keyword not in ("COPY", "ADD"):
            continue
        for src in _copy_sources(ins):
            kind = sensitive_copy_source(src)
            if not kind:
                continue
            rm = _removed_later(ctx, stage, ins, src)
            if rm:
                yield Hit(
                    ins.line,
                    f"{ins.keyword} {src} ({kind}) is deleted on line {rm.line}, but stays recoverable from "
                    "this instruction's layer",
                    instruction=ins,
                )


# ---------------------------------------------------------------------- ADD / curl


_URL = re.compile(r"^(?:https?|ftp)://|^git@|\.git(?:#.*)?$", re.IGNORECASE)
_ARCHIVE = re.compile(r"\.(?:tar|tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz|tar\.zst|tzst)$", re.IGNORECASE)


@rule(
    "DF009",
    "ADD downloads a remote file without a checksum",
    Severity.MEDIUM,
    "ADD with a URL fetches content at build time without verifying it. A compromised or changed "
    "download silently ends up in the image.",
    "Use `ADD --checksum=sha256:<hash> <url> <dest>` (BuildKit), or download with curl and verify with "
    "`sha256sum -c` in the same RUN.",
)
def check_add_url(ctx: DockerfileContext) -> Iterator[Hit]:
    for ins in ctx.df.instructions():
        if ins.keyword != "ADD" or ins.flag("checksum"):
            continue
        for src in _copy_sources(ins):
            if _URL.search(src) and not src.startswith(("git@",)) and not src.endswith(".git"):
                yield Hit(ins.line, f"ADD {src} is not verified with --checksum", instruction=ins)


@rule(
    "DF010",
    "ADD used instead of COPY",
    Severity.LOW,
    "ADD has implicit behaviour: it auto-extracts local archives and can fetch URLs. Using it for plain "
    "files makes it easy to unpack something unexpected into the image.",
    "Use COPY for local files and directories; keep ADD for the cases that need extraction or a verified "
    "remote download.",
    cis="4.9",
)
def check_add_local(ctx: DockerfileContext) -> Iterator[Hit]:
    for ins in ctx.df.instructions():
        if ins.keyword != "ADD" or ins.heredocs:
            continue
        sources = _copy_sources(ins)
        local = [s for s in sources if not _URL.search(s) and not _ARCHIVE.search(s)]
        if local and len(local) == len(sources):
            yield Hit(ins.line, f"ADD {' '.join(local)} copies local files; use COPY", instruction=ins)


_PIPE_TO_SHELL = re.compile(
    r"\b(?:curl|wget)\b[^;&|\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:/usr)?(?:/bin/)?"
    r"(?:ba|z|da|k|a)?sh\b|"
    r"\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?\$\((?:curl|wget)\b|"
    r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|"
    r"\b(?:curl|wget)\b[^;&|\n]*\|\s*(?:sudo\s+)?(?:python[0-9.]*|perl|ruby|node)\b"
)


@rule(
    "DF011",
    "Remote script piped to a shell",
    Severity.MEDIUM,
    "`curl ... | sh` executes whatever the server returns at build time, with no integrity check. A "
    "compromised host, CDN or DNS record gets code execution in your build and a backdoor in the image.",
    "Download the script to a file, verify a pinned checksum or signature, then run it. Better still, "
    "install from the distribution's package manager.",
)
def check_pipe_shell(ctx: DockerfileContext) -> Iterator[Hit]:
    for ins in ctx.df.instructions():
        if ins.keyword != "RUN":
            continue
        m = _PIPE_TO_SHELL.search(_run_text(ins))
        if m:
            yield Hit(
                ins.line, "RUN pipes a downloaded script straight into an interpreter", _short(m.group(0)), None, ins
            )


_INSECURE_PATTERNS: list[tuple[str, str]] = [
    (r"\bcurl\b[^;&|\n]*\s(?:--insecure|-[A-Za-z]*k[A-Za-z]*)(?=\s|$)", "curl with TLS verification disabled"),
    (r"\bwget\b[^;&|\n]*--no-check-certificate", "wget with TLS verification disabled"),
    (r"\bpip[0-9.]*\b[^;&|\n]*--trusted-host", "pip --trusted-host skips TLS verification"),
    (r"\b(?:npm|yarn|pnpm)\s+config\s+set\s+strict-ssl\s+false", "npm strict-ssl disabled"),
    (r"\bgit\s+config\b[^;&|\n]*http\.sslverify\s+(?:false|0)", "git TLS verification disabled"),
    (
        r"--allow-unauthenticated|AllowInsecureRepositories|--allow-insecure-repositories",
        "apt signature checks disabled",
    ),
    (r"\bapk\b[^;&|\n]*--allow-untrusted", "apk signature checks disabled"),
    (r"\b(?:yum|dnf|microdnf|zypper)\b[^;&|\n]*--nogpgcheck|gpgcheck\s*=\s*0", "RPM signature checks disabled"),
    (r"\brpm\b[^;&|\n]*--no(?:signature|digest)", "RPM signature checks disabled"),
    (r"\bNODE_TLS_REJECT_UNAUTHORIZED=['\"]?0", "Node.js TLS verification disabled"),
    (r"\bPYTHONHTTPSVERIFY=['\"]?0", "Python TLS verification disabled"),
    (r"\bGIT_SSL_NO_VERIFY=['\"]?(?:1|true)", "git TLS verification disabled"),
]
_INSECURE = [(re.compile(rx, re.IGNORECASE if "sslverify" in rx else 0), what) for rx, what in _INSECURE_PATTERNS]


@rule(
    "DF012",
    "TLS or signature verification disabled",
    Severity.HIGH,
    "The build turns off certificate or package-signature checks. Anyone on the network path (a proxy, "
    "a hijacked mirror, a hostile Wi-Fi) can then substitute packages or scripts that run as root in your "
    "build.",
    "Remove the flag. If a corporate proxy re-signs TLS, add its CA certificate to the image's trust store "
    "instead of disabling verification.",
)
def check_insecure(ctx: DockerfileContext) -> Iterator[Hit]:
    for ins in ctx.df.instructions():
        if ins.keyword not in ("RUN", "ENV", "ARG"):
            continue
        text = _run_text(ins) if ins.keyword == "RUN" else " ".join(f"{k}={v}" for k, v in parse_assignments(ins.args))
        for rx, what in _INSECURE:
            m = rx.search(text)
            if m:
                yield Hit(ins.line, what, _short(m.group(0)), instruction=ins)
                break


_CHMOD = re.compile(
    r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?P<mode>[0-7]?[0-7]{2}[2367]|[ugoa]*[oa][ugoa]*\+[rwxXst]*w[rwxXst]*)(?=\s)"
)


@rule(
    "DF013",
    "World-writable permissions",
    Severity.MEDIUM,
    "`chmod 777` (or `o+w`) lets any user in the container modify the files, including the application "
    "code or scripts that root later executes. It is usually a shortcut around an ownership problem.",
    "Give ownership to the runtime user instead: `COPY --chown=app:app ...` or `chown app:app`, with "
    "permissions such as 755 for directories and 644 for files.",
)
def check_chmod(ctx: DockerfileContext) -> Iterator[Hit]:
    for ins in ctx.df.instructions():
        if ins.keyword == "RUN":
            m = _CHMOD.search(_run_text(ins) + " ")
            if m:
                yield Hit(ins.line, f"chmod {m.group('mode')} makes files world-writable", instruction=ins)
        elif ins.keyword in ("COPY", "ADD"):
            mode = ins.flag("chmod")
            if mode and re.fullmatch(r"[0-7]?[0-7]{2}[2367]", mode):
                yield Hit(ins.line, f"{ins.keyword} --chmod={mode} makes files world-writable", instruction=ins)


@rule(
    "DF014",
    "SSH server in the image",
    Severity.MEDIUM,
    "Running sshd inside a container adds a long-lived remote-login service with its own keys and "
    "passwords to manage. Use `docker exec` / `kubectl exec` for shell access instead.",
    "Remove openssh-server and `EXPOSE 22`.",
    cis="5.6",
)
def check_ssh(ctx: DockerfileContext) -> Iterator[Hit]:
    for _, ins in _shipped_instructions(ctx):
        if ins.keyword == "EXPOSE":
            for port in ins.args.split():
                if port.split("/")[0] == "22":
                    yield Hit(ins.line, "EXPOSE 22 publishes an SSH port", instruction=ins)
        elif ins.keyword == "RUN" and re.search(r"\bopenssh-server\b|\bdropbear\b", _run_text(ins)):
            yield Hit(ins.line, "RUN installs an SSH server", instruction=ins)


@rule(
    "DF015",
    "sudo used in the image",
    Severity.MEDIUM,
    "sudo in a container is either unnecessary (the build already runs as root) or a privilege-escalation "
    "path at runtime. Its TTY and signal behaviour is also unreliable in containers.",
    "Run the privileged step before switching USER, and do not install sudo. If you need to drop "
    "privileges at runtime, use `gosu` or `su-exec`.",
)
def check_sudo(ctx: DockerfileContext) -> Iterator[Hit]:
    for ins in ctx.df.instructions():
        if ins.keyword == "RUN" and re.search(r"(?<![\w-])sudo(?![\w-])", _run_text(ins)):
            yield Hit(ins.line, "RUN uses or installs sudo", instruction=ins)


_BROAD_SOURCES = {".", "./", "*", "./*", "/"}


@rule(
    "DF017",
    "Whole build context copied without a .dockerignore",
    Severity.MEDIUM,
    "`COPY . .` with no `.dockerignore` sends everything in the build context into the image: `.git`, "
    "`.env` files, local credentials, editor backups and test data.",
    "Add a `.dockerignore` that excludes at least `.git`, `.env*`, `*.pem`, `*.key` and local config, or "
    "copy only the paths the app needs.",
)
def check_dockerignore(ctx: DockerfileContext) -> Iterator[Hit]:
    if ctx.context_dir is None:
        return
    df_name = Path(ctx.df.path).name
    if (ctx.context_dir / ".dockerignore").is_file() or (ctx.context_dir / f"{df_name}.dockerignore").is_file():
        return
    for _, ins in _shipped_instructions(ctx):
        if ins.keyword in ("COPY", "ADD") and not ins.flag("from"):
            broad = [s for s in _copy_sources(ins) if s in _BROAD_SOURCES]
            if broad:
                yield Hit(
                    ins.line,
                    f"{ins.keyword} {broad[0]} copies the whole build context and there is no .dockerignore",
                    instruction=ins,
                )
                return


@rule(
    "DF018",
    "Extra package index (dependency confusion)",
    Severity.LOW,
    "`pip install --extra-index-url` makes pip pick the highest version from *either* index. An attacker "
    "who publishes your internal package name on PyPI with a higher version gets their code installed.",
    "Use `--index-url` pointing at a proxy that serves both internal and public packages, or pin hashes "
    "with `--require-hashes`.",
)
def check_extra_index(ctx: DockerfileContext) -> Iterator[Hit]:
    for ins in ctx.df.instructions():
        if ins.keyword in ("RUN", "ENV", "ARG"):
            text = _run_text(ins) if ins.keyword == "RUN" else ins.args
            if re.search(r"--extra-index-url|PIP_EXTRA_INDEX_URL", text) and "--require-hashes" not in text:
                yield Hit(ins.line, "pip uses --extra-index-url", instruction=ins)
