"""Command-line interface: ``dockaudit file``, ``dockaudit image``, ``dockaudit rules``, ``dockaudit explain``."""

from __future__ import annotations

import argparse
import os
import sys
import textwrap
from pathlib import Path

from . import __version__
from .engine import (
    ConfigError,
    Options,
    discover,
    exit_code,
    find_config,
    load_config,
    resolve_image,
    scan_dockerfile,
    scan_dockerfile_text,
    scan_image,
)
from .image import ImageError
from .model import REGISTRY, Report, Severity
from .report import render_github, render_json, render_markdown, render_sarif, render_text

FORMATS = ("text", "json", "sarif", "markdown")
COMMANDS = ("file", "image", "rules", "explain")


def _severity_arg(value: str) -> Severity | None:
    if value.lower() == "none":
        return None
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _id_list(value: str) -> set[str]:
    return {v.strip().upper() for v in value.replace(",", " ").split() if v.strip()}


def _common(p: argparse.ArgumentParser) -> None:
    out = p.add_argument_group("output")
    out.add_argument("-f", "--format", choices=FORMATS, default="text", help="report format (default: text)")
    out.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")
    out.add_argument("--sarif-file", metavar="FILE", help="also write SARIF 2.1.0 to FILE")
    out.add_argument("--no-color", action="store_true", help="disable coloured output (also NO_COLOR)")
    out.add_argument("-q", "--quiet", action="store_true", help="omit the fix line under each finding")
    out.add_argument(
        "--github",
        action="store_true",
        help="emit GitHub annotations, a job summary and step outputs (auto when GITHUB_ACTIONS=true)",
    )
    sel = p.add_argument_group("rules")
    sel.add_argument(
        "--fail-on",
        type=_severity_arg,
        default=argparse.SUPPRESS,
        metavar="SEVERITY",
        help="exit 1 at or above this severity (info, low, medium, high, critical, none; default: high)",
    )
    sel.add_argument("--skip", type=_id_list, default=set(), metavar="IDS", help="comma-separated rule IDs to skip")
    sel.add_argument("--only", type=_id_list, default=set(), metavar="IDS", help="run only these rule IDs")
    sel.add_argument("--config", metavar="FILE", help="config file (default: nearest .dockaudit.toml)")
    sel.add_argument("--no-config", action="store_true", help="ignore .dockaudit.toml")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dockaudit",
        description="Audit Dockerfiles and container images for root users, unpinned tags, leaked secrets, "
        "missing health checks and more.",
        epilog="Run `dockaudit <command> -h` for command options. Exit codes: 0 clean, 1 findings at or above "
        "--fail-on, 2 usage or scan error.",
    )
    parser.add_argument("--version", action="version", version=f"dockaudit {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="command")

    pf = sub.add_parser(
        "file",
        help="lint Dockerfiles (the default command)",
        description="Lint Dockerfiles. "
        "Directories are searched for Dockerfile, Containerfile, Dockerfile.* and *.Dockerfile. "
        "Use - to read from stdin.",
    )
    pf.add_argument("paths", nargs="*", default=["."], help="Dockerfiles or directories (default: .)")
    pf.add_argument(
        "--build-arg", action="append", default=[], metavar="KEY=VALUE", help="value for an ARG used in FROM"
    )
    pf.add_argument(
        "--context",
        metavar="DIR",
        help="build context directory, for the .dockerignore check (default: the Dockerfile's directory)",
    )
    pf.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths")
    _common(pf)

    pi = sub.add_parser(
        "image",
        help="audit a built image",
        description="Audit a built image: its config, build history and every layer's files, including files "
        "that later layers deleted. TARGET is a `docker save` tarball, an OCI layout (tar or directory) or an "
        "image reference. References are read from the local Docker daemon when it has them, otherwise pulled "
        "from the registry (no daemon needed).",
    )
    pi.add_argument("targets", nargs="+", metavar="TARGET", help="archive path or image reference")
    src = pi.add_mutually_exclusive_group()
    src.add_argument(
        "--remote", dest="source", action="store_const", const="remote", help="always pull from the registry"
    )
    src.add_argument("--docker", dest="source", action="store_const", const="docker", help="always use `docker save`")
    pi.set_defaults(source="auto")
    pi.add_argument("--platform", help="platform to audit from multi-arch images (default: linux/amd64)")
    pi.add_argument("--max-age-days", type=int, help="flag images older than this (IMG010, default 180, 0 = off)")
    pi.add_argument("--no-layers", action="store_true", help="check config and history only; skip layer contents")
    _common(pi)

    pr = sub.add_parser("rules", help="list all rules")
    pr.add_argument("--kind", choices=("dockerfile", "image"), help="only list one kind of rule")
    pr.add_argument("-f", "--format", choices=("text", "markdown"), default="text")

    pe = sub.add_parser("explain", help="show a rule's description and fix")
    pe.add_argument("rule_id", metavar="RULE")
    return parser


def _options(args: argparse.Namespace, start: Path) -> Options:
    options = Options()
    if not args.no_config:
        cfg = Path(args.config) if args.config else find_config(start)
        if cfg is not None:
            load_config(cfg, options)
    unknown = sorted(i for i in (args.skip | args.only) if i not in REGISTRY.rules)
    if unknown:
        raise ConfigError(f"unknown rule ID(s): {', '.join(unknown)}")
    options.skip |= args.skip
    if args.only:
        options.only = set(args.only)
    if hasattr(args, "fail_on"):
        options.fail_on = args.fail_on
    return options


def _emit(reports: list[Report], args: argparse.Namespace, options: Options) -> int:
    color = (
        args.format == "text"
        and not args.output
        and not args.no_color
        and "NO_COLOR" not in os.environ
        and sys.stdout.isatty()
    )
    renderers = {
        "text": lambda: render_text(reports, color=color, verbose=not args.quiet),
        "json": lambda: render_json(reports),
        "sarif": lambda: render_sarif(reports),
        "markdown": lambda: render_markdown(reports),
    }
    text = renderers[args.format]()
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if args.sarif_file:
        Path(args.sarif_file).write_text(render_sarif(reports), encoding="utf-8")

    if args.github or os.environ.get("GITHUB_ACTIONS") == "true":
        sys.stdout.write(render_github(reports))
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as f:
                f.write(render_markdown(reports) + "\n")
        outputs = os.environ.get("GITHUB_OUTPUT")
        if outputs:
            totals = {s.label: 0 for s in Severity}
            for r in reports:
                for k, v in r.counts().items():
                    totals[k] += v
            with open(outputs, "a", encoding="utf-8") as f:
                f.write(f"findings={sum(totals.values())}\n")
                for k, v in totals.items():
                    f.write(f"{k}={v}\n")

    for r in reports:
        if r.error:
            print(f"dockaudit: {r.target}: {r.error}", file=sys.stderr)
    return exit_code(reports, options.fail_on)


def cmd_file(args: argparse.Namespace) -> int:
    start = Path(args.paths[0]) if args.paths and args.paths[0] != "-" else Path.cwd()
    options = _options(args, start if start.is_dir() else start.parent)
    for item in args.build_arg:
        if "=" not in item:
            raise ConfigError(f"--build-arg expects KEY=VALUE, got {item!r}")
        k, v = item.split("=", 1)
        options.build_args[k] = v
    if args.context:
        options.context_dir = Path(args.context)
    options.exclude += args.exclude

    reports: list[Report] = []
    paths = [p for p in args.paths if p != "-"]
    if "-" in args.paths:
        reports.append(scan_dockerfile_text(sys.stdin.read(), "<stdin>", options))
    if paths:
        try:
            files = discover(paths, options.exclude)
        except FileNotFoundError as exc:
            print(f"dockaudit: {exc}: no such file or directory", file=sys.stderr)
            return 2
        if not files and not reports:
            print(f"dockaudit: no Dockerfiles found in {', '.join(paths)}", file=sys.stderr)
            return 2
        reports.extend(scan_dockerfile(f, options) for f in files)
    return _emit(reports, args, options)


def cmd_image(args: argparse.Namespace) -> int:
    options = _options(args, Path.cwd())
    if args.platform:
        options.platform = args.platform
    if args.max_age_days is not None:
        options.image.max_age_days = args.max_age_days
    if args.no_layers:
        options.image.scan_layers = False
    reports = []
    for target in args.targets:
        try:
            image = resolve_image(target, options, args.source)
            reports.append(scan_image(image, options))
        except ImageError as exc:
            reports.append(Report(target=target, kind="image", error=str(exc)))
    return _emit(reports, args, options)


def cmd_rules(args: argparse.Namespace) -> int:
    rules = [r for r in REGISTRY.rules.values() if not args.kind or r.kind == args.kind]
    rules.sort(key=lambda r: r.id)
    if args.format == "markdown":
        print("| ID | Rule | Severity | CIS |")
        print("|---|---|---|---|")
        for r in rules:
            print(f"| `{r.id}` | {r.title} | {r.severity.label} | {r.cis or '–'} |")
        return 0
    for r in rules:
        cis = f"  [CIS {r.cis}]" if r.cis else ""
        print(f"{r.id:<7} {r.severity.label:<9} {r.title}{cis}")
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    rule = REGISTRY.rules.get(args.rule_id.upper())
    if rule is None:
        print(f"dockaudit: unknown rule {args.rule_id!r} (see `dockaudit rules`)", file=sys.stderr)
        return 2
    wrap = lambda s: textwrap.fill(s.replace("`", ""), width=88, initial_indent="  ", subsequent_indent="  ")  # noqa: E731
    print(f"{rule.id}: {rule.title}")
    print(
        f"  severity: {rule.severity.label}   applies to: {rule.kind}"
        + (f"   CIS Docker Benchmark: {rule.cis}" if rule.cis else "")
    )
    print()
    print(wrap(rule.description))
    print()
    print("  Fix:")
    print(wrap(rule.fix))
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        # Legacy Windows consoles can't encode the ✔ and emoji in reports; degrade instead of crashing.
        if hasattr(stream, "reconfigure") and (stream.encoding or "").lower().replace("-", "") != "utf8":
            stream.reconfigure(errors="replace")
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version"):
        argv.insert(0, "file")
    if not argv:
        argv = ["file"]
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {"file": cmd_file, "image": cmd_image, "rules": cmd_rules, "explain": cmd_explain}
    try:
        return handlers[args.command](args)
    except ConfigError as exc:
        print(f"dockaudit: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
