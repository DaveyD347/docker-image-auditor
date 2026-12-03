"""Image rules (IMG0xx): checks on the image config, history and layer contents."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .dockerfile import split_image_ref
from .image import Image, iter_layer
from .model import REGISTRY, Finding, Report, Rule, Severity
from .rules_dockerfile import ROOT_USERS
from .secrets import article, find_secrets, is_secret_name, redact, scrub, sensitive_file_kind


def _define(id: str, title: str, severity: Severity, description: str, fix: str, cis: str | None = None) -> Rule:
    return REGISTRY.define(Rule(id, title, severity, description, fix, cis, kind="image"))


IMG001 = _define(
    "IMG001",
    "Image runs as root",
    Severity.HIGH,
    "The image config has no `User` (or sets root / UID 0), so containers start as root unless the "
    "runtime overrides it. A compromised process then has root inside the container.",
    "Add `USER <uid>` to the Dockerfile's final stage, or run with `--user` / `runAsNonRoot` as a stopgap.",
    cis="4.1",
)
IMG002 = _define(
    "IMG002",
    "No HEALTHCHECK in image",
    Severity.LOW,
    "The image does not define a health check, so Docker cannot tell a hung container from a healthy one.",
    "Add a `HEALTHCHECK` instruction (or define liveness/readiness probes where Kubernetes runs it).",
    cis="4.6",
)
IMG003 = _define(
    "IMG003",
    "Image referenced by the latest tag",
    Severity.MEDIUM,
    "`latest` is mutable: the image you audited today is not necessarily the one that is deployed tomorrow.",
    "Deploy by immutable version tag or, better, by digest (`repo@sha256:...`).",
)
IMG004 = _define(
    "IMG004",
    "Secret in image environment",
    Severity.HIGH,
    "An environment variable baked into the image config looks like a credential. Anyone who can pull the "
    "image can read it with `docker inspect`.",
    "Remove the ENV from the Dockerfile, rotate the credential and inject it at runtime from a secret store.",
    cis="4.10",
)
IMG005 = _define(
    "IMG005",
    "Secret in build history",
    Severity.HIGH,
    "The image history (`docker history --no-trunc`) records each build step's command line, including "
    "build arguments. A secret passed with `--build-arg` or typed into a RUN line is readable by anyone "
    "with the image.",
    "Rotate the credential and rebuild using `RUN --mount=type=secret` instead of build args.",
    cis="4.10",
)
IMG006 = _define(
    "IMG006",
    "Credential file in image",
    Severity.HIGH,
    "A file that is a credential by its nature (SSH private key, `.env`, cloud or registry credentials, a key "
    "store, `.git`) is present in the image's final filesystem.",
    "Remove it from the build (and add it to `.dockerignore`), rotate the credential, and mount secrets at "
    "build time or runtime instead.",
    cis="4.10",
)
IMG007 = _define(
    "IMG007",
    "Secret found in image file",
    Severity.CRITICAL,
    "A file in the image contains a string that matches a known credential format (cloud keys, private keys, "
    "API tokens, a password in a URL).",
    "Rotate the credential, remove it from the image, and load it at runtime from a secret store.",
    cis="4.10",
)
IMG008 = _define(
    "IMG008",
    "Deleted secret still recoverable from a layer",
    Severity.CRITICAL,
    "A credential was added in one layer and deleted or overwritten in a later one. Layers are immutable: "
    "the original file is still inside the earlier layer and anyone with the image can extract it with "
    "`docker save` and `tar`.",
    "Rotate the credential. Rebuild so the secret never lands in a layer: use `RUN --mount=type=secret`, or "
    "a multi-stage build whose final stage copies only the build output. `docker build --squash` is not a fix "
    "for images that were already pushed.",
    cis="4.10",
)
IMG009 = _define(
    "IMG009",
    "SSH port exposed",
    Severity.MEDIUM,
    "The image exposes port 22, which usually means an SSH daemon runs inside the container.",
    "Remove sshd and `EXPOSE 22`; use `docker exec` or `kubectl exec` for shell access.",
    cis="5.6",
)
IMG010 = _define(
    "IMG010",
    "Image is stale",
    Severity.LOW,
    "The image was built a long time ago. Its OS packages and runtimes have almost certainly missed "
    "security updates since then.",
    "Rebuild regularly (weekly is common) from an updated base image, and automate it in CI.",
)


DEFAULT_ALLOW_PATHS = [
    "*/test/*",
    "*/tests/*",
    "*/testdata/*",
    "*/test_data/*",
    "*/testing/*",
    "*/fixtures/*",
    "*/__fixtures__/*",
    "*/examples/*",
    "/usr/share/doc/*",
    "/usr/share/man/*",
    "/usr/share/info/*",
    "*/man/man[1-9]*/*",
    "*/node_modules/*/docs/*",
    "*/node_modules/*.md",
    "*/node_modules/*.d.ts",
    "/etc/ssl/private/ssl-cert-snakeoil.key",
    "/proc/*",
    "/sys/*",
]


@dataclass
class ImageScanOptions:
    max_file_size: int = 1 << 20
    max_age_days: int = 180
    allow_paths: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOW_PATHS))
    scan_layers: bool = True
    now: datetime | None = None


@dataclass
class _Record:
    path: str
    layer: int
    kind: str  # description of what was found
    secret: bool  # True: content matched a secret pattern; False: credential by file name
    evidence: str | None = None
    removed_in: int | None = None
    how: str = ""


def _short(text: str, limit: int = 100) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _layer_label(image: Image, idx: int) -> str:
    hist = image.layer_history()
    entry = hist[idx] if idx < len(hist) else None
    label = f"layer {idx + 1}/{len(image.layers)}"
    if entry and entry.created_by:
        cmd = re.sub(r"^/bin/sh -c (#\(nop\)\s*)?", "", scrub(entry.created_by))
        label += f" ({_short(cmd, 70)})"
    return label


def audit_image(image: Image, options: ImageScanOptions | None = None) -> Report:
    opts = options or ImageScanOptions()
    report = Report(target=image.reference, kind="image")
    cfg = image.runtime
    findings: list[Finding] = []

    def add(rule: Rule, message: str, evidence: str | None = None, severity: Severity | None = None, **ctx) -> None:
        findings.append(
            Finding(rule, message, image.reference, None, severity, evidence, {k: str(v) for k, v in ctx.items()})
        )

    user = (cfg.get("User") or "").strip()
    report.summary.update(
        {
            "platform": image.platform,
            "layers": str(len(image.layers)),
            "user": user or "(none: root)",
            "created": image.config.get("created", "unknown"),
            "source": image.source,
        }
    )
    if image.digest:
        report.summary["digest"] = image.digest

    # IMG001 user
    if not user or user.lower() in ROOT_USERS:
        add(
            IMG001, "image config has no User; containers run as root" if not user else f"image config sets User={user}"
        )

    # IMG002 healthcheck
    hc = cfg.get("Healthcheck") or {}
    test = hc.get("Test") or []
    if not test:
        add(IMG002, "image defines no HEALTHCHECK")
    elif test[0].upper() == "NONE":
        add(IMG002, "HEALTHCHECK is explicitly disabled (NONE)")

    # IMG003 latest tag
    refs = [] if image.source in ("docker-archive", "oci-layout") else [image.reference]
    refs += image.repo_tags
    for ref in refs:
        _, tag, digest = split_image_ref(ref)
        if digest is None and (tag is None or tag == "latest"):
            add(IMG003, f"{ref} " + ("has no tag (defaults to latest)" if tag is None else "uses the latest tag"))
            break

    # IMG004 env
    for item in cfg.get("Env") or []:
        name, _, value = item.partition("=")
        hits = find_secrets(value)
        if hits:
            add(IMG004, f"ENV {name} contains {article(hits[0].kind)}", f"{name}={hits[0].redacted}", Severity.CRITICAL)
        elif is_secret_name(name) and value and not value.startswith("/"):
            add(IMG004, f"ENV {name} looks like a credential", f"{name}={redact(value)}")

    # IMG005 history
    for n, entry in enumerate(image.history, 1):
        cmd = entry.created_by
        reported = False
        for m in find_secrets(cmd):
            add(IMG005, f"history step {n} contains {article(m.kind)}", m.redacted, Severity.CRITICAL)
            reported = True
        args = re.match(r"^(?:RUN\s+)?\|(\d+)\s+(.*)", cmd)
        if args and not reported:
            count = int(args.group(1))
            pairs = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)=(\S*)", args.group(2))[:count]
            for name, value in pairs:
                if is_secret_name(name) and value:
                    add(IMG005, f"history step {n} records build argument {name}", f"{name}={redact(value)}")

    # IMG009 ssh
    for port in (cfg.get("ExposedPorts") or {}).keys():
        if port.split("/")[0] == "22":
            add(IMG009, f"image exposes {port}")

    # IMG010 age
    created = image.config.get("created")
    if created and opts.max_age_days > 0:
        try:
            ts = datetime.fromisoformat(created.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=UTC)
        except ValueError:
            ts = None
        if ts and ts.year > 1980:  # reproducible builds often use the epoch
            now = opts.now or datetime.now(UTC)
            age = (now - ts).days
            if age > opts.max_age_days:
                add(IMG010, f"image was built {age} days ago ({ts.date().isoformat()})")

    # IMG006/007/008 layers
    if opts.scan_layers:
        layer_findings, files, total = _scan_layers(image, opts)
        findings.extend(layer_findings)
        report.summary["files scanned"] = f"{files} of {total}"
    report.findings = sorted(findings, key=Finding.sort_key)
    return report


def _allowed(path: str, allow: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, pat) for pat in allow)


def _scan_layers(image: Image, opts: ImageScanOptions) -> tuple[list[Finding], int, int]:
    records: list[_Record] = []
    active: dict[str, list[_Record]] = {}
    scanned = total = 0

    def remove(prefix: str, layer: int, how: str, exact: bool = True, children: bool = True) -> None:
        for path in list(active):
            if (exact and path == prefix) or (children and path.startswith(prefix.rstrip("/") + "/")):
                keep = []
                for rec in active[path]:
                    if rec.layer < layer:
                        rec.removed_in, rec.how = layer, how
                    else:
                        keep.append(rec)
                if keep:
                    active[path] = keep
                else:
                    del active[path]

    for idx, layer in enumerate(image.layers):
        for entry in iter_layer(layer):
            if entry.whiteout == "file":
                remove(entry.path, idx, "deleted")
                continue
            if entry.whiteout == "opaque":
                remove(entry.path, idx, "deleted (directory replaced)", exact=False)
                continue
            if entry.path in active:
                remove(entry.path, idx, "overwritten", children=False)
            if entry.type != "file":
                continue
            total += 1
            if _allowed(entry.path, opts.allow_paths):
                continue
            content = None
            if entry.size <= opts.max_file_size and entry.read is not None:
                content = entry.read(entry.size)
                if b"\0" in content[:8192]:
                    content = None  # binary
                else:
                    scanned += 1
            kind = sensitive_file_kind(entry.path, content if content is not None else b"")
            matches = find_secrets(content.decode("latin-1"), limit=3) if content is not None else []
            rec = None
            if matches:
                ev = ", ".join(dict.fromkeys(m.redacted for m in matches))
                what = matches[0].kind
                if kind and matches[0].kind.lower() not in kind.lower():
                    what = f"{kind} containing {article(matches[0].kind)}"
                elif kind:
                    what = kind
                rec = _Record(entry.path, idx, what, secret=True, evidence=ev)
            elif kind:
                rec = _Record(entry.path, idx, kind, secret=False)
            if rec is not None:
                records.append(rec)
                active.setdefault(entry.path, []).append(rec)

    findings: list[Finding] = []
    for rec in records:
        where = _layer_label(image, rec.layer)
        if rec.removed_in is not None:
            findings.append(
                Finding(
                    IMG008,
                    f"{rec.path} ({rec.kind}) was added in {where} and {rec.how} in layer "
                    f"{rec.removed_in + 1}, but is still in the earlier layer",
                    image.reference,
                    evidence=rec.evidence,
                    context={"path": rec.path, "layer": str(rec.layer + 1)},
                )
            )
        elif rec.secret:
            findings.append(
                Finding(
                    IMG007,
                    (
                        f"{rec.path} is {article(rec.kind)}"
                        if " containing " in rec.kind
                        else f"{rec.path} contains {article(rec.kind)}"
                    )
                    + f" (from {where})",
                    image.reference,
                    evidence=rec.evidence,
                    context={"path": rec.path, "layer": str(rec.layer + 1)},
                )
            )
        else:
            findings.append(
                Finding(
                    IMG006,
                    f"{rec.path}: {rec.kind} (from {where})",
                    image.reference,
                    context={"path": rec.path, "layer": str(rec.layer + 1)},
                )
            )
    return findings, scanned, total


def iter_rules() -> Iterator[Rule]:
    yield from (r for r in REGISTRY.rules.values() if r.kind == "image")
