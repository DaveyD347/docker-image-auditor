"""Run rules against targets and apply configuration (skips, severity overrides, suppressions)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import rules_dockerfile  # noqa: F401  (registers DF rules)
from .dockerfile import Dockerfile, DockerfileError, parse, parse_file
from .image import Image, ImageError, load_archive
from .model import REGISTRY, Finding, Report, Severity
from .rules_dockerfile import DockerfileContext
from .rules_image import DEFAULT_ALLOW_PATHS, ImageScanOptions, audit_image

DOCKERFILE_NAMES = ("Dockerfile", "Containerfile")
CONFIG_NAMES = (".dockaudit.toml",)


class ConfigError(ValueError):
    pass


@dataclass
class Options:
    skip: set[str] = field(default_factory=set)
    only: set[str] = field(default_factory=set)
    severity: dict[str, Severity] = field(default_factory=dict)
    exclude: list[str] = field(default_factory=list)
    build_args: dict[str, str] = field(default_factory=dict)
    context_dir: Path | None = None
    fail_on: Severity | None = Severity.HIGH
    platform: str = "linux/amd64"
    image: ImageScanOptions = field(default_factory=ImageScanOptions)

    def enabled(self, rule_id: str) -> bool:
        if self.only and rule_id not in self.only:
            return False
        return rule_id not in self.skip


def _ids(value: object, key: str) -> set[str]:
    if isinstance(value, str):
        value = [v for v in value.replace(",", " ").split() if v]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"`{key}` must be a list of rule IDs")
    ids = {v.strip().upper() for v in value}
    unknown = sorted(i for i in ids if i not in REGISTRY.rules)
    if unknown:
        raise ConfigError(f"`{key}`: unknown rule ID(s): {', '.join(unknown)}")
    return ids


def load_config(path: Path, options: Options) -> Options:
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except OSError as exc:
        raise ConfigError(f"{path}: {exc.strerror or exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    known = {"skip", "only", "severity", "exclude", "fail-on", "build-args", "platform", "image"}
    extra = sorted(set(data) - known)
    if extra:
        raise ConfigError(f"{path}: unknown setting(s): {', '.join(extra)}")
    try:
        if "skip" in data:
            options.skip |= _ids(data["skip"], "skip")
        if "only" in data:
            options.only |= _ids(data["only"], "only")
        for rid, sev in (data.get("severity") or {}).items():
            if rid.upper() not in REGISTRY.rules:
                raise ConfigError(f"`severity`: unknown rule ID {rid}")
            options.severity[rid.upper()] = Severity.parse(str(sev))
        if "exclude" in data:
            options.exclude += [str(x) for x in data["exclude"]]
        if "fail-on" in data:
            options.fail_on = None if str(data["fail-on"]).lower() == "none" else Severity.parse(str(data["fail-on"]))
        for k, v in (data.get("build-args") or {}).items():
            options.build_args.setdefault(str(k), str(v))
        if "platform" in data:
            options.platform = str(data["platform"])
        img = data.get("image") or {}
        extra = sorted(set(img) - {"max-age-days", "max-file-size-kb", "allow-paths"})
        if extra:
            raise ConfigError(f"[image]: unknown setting(s): {', '.join(extra)}")
        if "max-age-days" in img:
            options.image.max_age_days = int(img["max-age-days"])
        if "max-file-size-kb" in img:
            options.image.max_file_size = int(img["max-file-size-kb"]) * 1024
        if "allow-paths" in img:
            options.image.allow_paths = list(DEFAULT_ALLOW_PATHS) + [str(p) for p in img["allow-paths"]]
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from None
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"{path}: {exc}") from None
    return options


def find_config(start: Path) -> Path | None:
    cur = start.resolve()
    for d in [cur, *cur.parents]:
        for name in CONFIG_NAMES:
            if (d / name).is_file():
                return d / name
        if (d / ".git").exists():
            break
    return None


# ------------------------------------------------------------------- Dockerfiles


def is_dockerfile_name(name: str) -> bool:
    lower = name.lower()
    return (
        lower in ("dockerfile", "containerfile")
        or lower.startswith(("dockerfile.", "containerfile."))
        or lower.endswith((".dockerfile", ".containerfile"))
    ) and not lower.endswith(".dockerignore")


def discover(paths: list[str], exclude: list[str]) -> list[Path]:
    from fnmatch import fnmatch

    out: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            out.append(p)
            continue
        if not p.is_dir():
            raise FileNotFoundError(raw)
        for root, dirs, files in os.walk(p):
            dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules", ".venv", "venv", "__pycache__"))
            for name in sorted(files):
                if is_dockerfile_name(name):
                    out.append(Path(root) / name)
    seen: set[str] = set()
    result = []
    for f in out:
        rel = f.as_posix()
        if any(fnmatch(rel, pat) or fnmatch(rel.lstrip("./"), pat) for pat in exclude):
            continue
        if rel not in seen:
            seen.add(rel)
            result.append(f)
    return result


def _apply(findings: list[Finding], options: Options) -> list[Finding]:
    out = []
    for f in findings:
        if not options.enabled(f.rule_id):
            continue
        if f.rule_id in options.severity:
            f.severity = options.severity[f.rule_id]
        out.append(f)
    out.sort(key=Finding.sort_key)
    return out


def lint_dockerfile(df: Dockerfile, options: Options, context_dir: Path | None = None) -> Report:
    report = Report(target=df.path, kind="dockerfile")
    ctx = DockerfileContext(df, context_dir)
    findings: list[Finding] = []
    file_ignores = df.file_ignores
    for rule_id, check in REGISTRY.checks.items():
        rule = REGISTRY.rules[rule_id]
        if rule.kind != "dockerfile" or not options.enabled(rule_id):
            continue
        if rule_id in file_ignores or "ALL" in file_ignores:
            continue
        for hit in check(ctx):  # type: ignore[attr-defined]
            if hit.instruction is not None and (rule_id in hit.instruction.ignores or "ALL" in hit.instruction.ignores):
                continue
            if hit.instruction is None and hit.line is not None:
                ins = _instruction_at(df, hit.line)
                if ins is not None and (rule_id in ins.ignores or "ALL" in ins.ignores):
                    continue
            findings.append(Finding(rule, hit.message, df.path, hit.line, hit.severity, hit.evidence))
    report.findings = _apply(findings, options)
    report.summary["stages"] = str(len(df.stages))
    if df.final is not None:
        report.summary["final base"] = df.final.base or df.final.base_raw
    return report


def _instruction_at(df: Dockerfile, line: int):
    for ins in df.instructions():
        if ins.line == line:
            return ins
    return None


def scan_dockerfile(path: Path, options: Options) -> Report:
    try:
        df = parse_file(path, options.build_args)
    except DockerfileError as exc:
        report = Report(target=str(path), kind="dockerfile")
        report.error = str(exc)
        return report
    context = options.context_dir if options.context_dir is not None else path.parent
    return lint_dockerfile(df, options, context)


def scan_dockerfile_text(text: str, name: str, options: Options) -> Report:
    df = parse(text, name, options.build_args)
    return lint_dockerfile(df, options, options.context_dir)


# ------------------------------------------------------------------------ images


def scan_image(image: Image, options: Options) -> Report:
    report = audit_image(image, options.image)
    report.findings = _apply(report.findings, options)
    return report


def resolve_image(target: str, options: Options, source: str = "auto") -> Image:
    """Load ``target`` from an archive, the local Docker daemon or a registry.

    ``source`` is ``auto`` (archive if the path exists, else the daemon if
    available, else the registry), ``archive``, ``docker`` or ``remote``.
    """
    if source in ("auto", "archive") and Path(target).exists():
        return load_archive(target, options.platform)
    if source == "archive":
        raise ImageError(f"{target}: no such file or directory")
    if source == "docker" or (source == "auto" and shutil.which("docker") and _docker_has(target)):
        return _docker_save(target, options.platform)
    from .registry import RegistryClient

    client = RegistryClient()
    image = client.pull(target, options.platform)
    image._client = client  # type: ignore[attr-defined]  # keep temp blobs alive
    return image


def _docker_has(ref: str) -> bool:
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", "--", ref],
            capture_output=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def _docker_save(ref: str, platform: str) -> Image:
    if not shutil.which("docker"):
        raise ImageError("the docker CLI is not installed; pass an archive or use --remote")
    tmp = tempfile.TemporaryDirectory(prefix="dockaudit-")
    out = Path(tmp.name) / "image.tar"
    try:
        r = subprocess.run(
            ["docker", "image", "save", "-o", str(out), "--", ref], capture_output=True, timeout=1800, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        tmp.cleanup()
        raise ImageError(f"docker image save failed: {exc}") from exc
    if r.returncode != 0:
        tmp.cleanup()
        msg = r.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ImageError(f"docker image save {ref} failed: {msg[-1] if msg else 'unknown error'}")
    image = load_archive(out, platform, reference=ref)
    image._tmp = tmp  # type: ignore[attr-defined]
    return image


def exit_code(reports: list[Report], fail_on: Severity | None) -> int:
    if any(r.error for r in reports):
        return 2
    if fail_on is None:
        return 0
    for r in reports:
        worst = r.worst()
        if worst is not None and worst >= fail_on:
            return 1
    return 0
