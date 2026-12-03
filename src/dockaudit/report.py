"""Output formats: text, JSON, SARIF 2.1.0, Markdown and GitHub workflow commands."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable

from . import __version__
from .model import REGISTRY, Finding, Report, Rule, Severity

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[1;33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[37m",
}
_BOLD, _DIM, _RESET, _GREEN = "\033[1m", "\033[2m", "\033[0m", "\033[1;32m"
_ICONS = {Severity.CRITICAL: "🟣", Severity.HIGH: "🔴", Severity.MEDIUM: "🟠", Severity.LOW: "🔵", Severity.INFO: "⚪"}


def _location(f: Finding) -> str:
    return f"{f.target}:{f.line}" if f.line else f.target


def render_text(reports: list[Report], color: bool = False, verbose: bool = True) -> str:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    out: list[str] = []
    for r in reports:
        kind = "Dockerfile" if r.kind == "dockerfile" else "Image"
        out.append(c(_BOLD, f"{kind}: {r.target}"))
        if r.summary:
            out.append(c(_DIM, "  " + " · ".join(f"{k}: {v}" for k, v in r.summary.items())))
        if r.error:
            out.append(c(_COLORS[Severity.HIGH], f"  error: {r.error}"))
        for w in r.warnings:
            out.append(c(_DIM, f"  warning: {w}"))
        if not r.findings and not r.error:
            out.append(c(_GREEN, "  ✔ no findings"))
        for f in r.findings:
            sev = f.effective_severity
            tag = f" {sev.name:<8} " if color else f"{sev.name:<8}"
            loc = f"line {f.line}" if f.line else ""
            head = f"  {c(_COLORS[sev], tag)} {c(_BOLD, f.rule_id)} {f.rule.title}"
            if loc:
                head += c(_DIM, f"  ({loc})")
            out.append(head)
            out.append(f"      {f.message}")
            if f.evidence:
                out.append(c(_DIM, f"      evidence: {f.evidence}"))
            if verbose:
                out.append(c(_DIM, f"      fix: {_plain(f.rule.fix)}"))
        counts = r.counts()
        if r.findings:
            parts = [f"{n} {k}" for k, n in counts.items() if n]
            out.append(c(_DIM, f"  {len(r.findings)} finding(s): " + ", ".join(parts)))
        out.append("")
    total = sum(len(r.findings) for r in reports)
    out.append(f"Scanned {len(reports)} target(s), {total} finding(s).")
    return "\n".join(out) + "\n"


def _plain(md: str) -> str:
    return md.replace("`", "")


def render_json(reports: list[Report]) -> str:
    data = {
        "tool": {"name": "dockaudit", "version": __version__},
        "targets": [
            {
                "target": r.target,
                "kind": r.kind,
                "summary": r.summary,
                "counts": r.counts(),
                "error": r.error,
                "warnings": r.warnings,
                "findings": [_finding_dict(f) for f in r.findings],
            }
            for r in reports
        ],
    }
    return json.dumps(data, indent=2) + "\n"


def _finding_dict(f: Finding) -> dict:
    d = {
        "rule": f.rule_id,
        "title": f.rule.title,
        "severity": f.effective_severity.label,
        "message": f.message,
        "line": f.line,
        "evidence": f.evidence,
        "fix": f.rule.fix,
        "cis": f.rule.cis,
    }
    if f.context:
        d["context"] = f.context
    return d


def _rule_sarif(rule: Rule) -> dict:
    props = {"security-severity": rule.severity.security_severity, "tags": ["security", "docker", rule.kind]}
    if rule.cis:
        props["tags"].append(f"CIS-Docker-{rule.cis}")
    return {
        "id": rule.id,
        "name": re.sub(r"[^A-Za-z0-9]+", "", rule.title.title()),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {"text": _plain(rule.fix), "markdown": f"**Fix:** {rule.fix}"},
        "helpUri": rule.help_uri,
        "defaultConfiguration": {"level": rule.severity.sarif_level},
        "properties": props,
    }


def _sarif_uri(target: str) -> str:
    uri = target.replace("\\", "/")
    if uri.startswith("./"):
        uri = uri[2:]
    return uri


def render_sarif(reports: list[Report]) -> str:
    used: dict[str, Rule] = {}
    results = []
    for r in reports:
        for f in r.findings:
            used[f.rule_id] = f.rule
            text = f.message + (f" ({f.evidence})" if f.evidence else "")
            if r.kind == "image":
                text = f"[{r.target}] {text}"
            result = {
                "ruleId": f.rule_id,
                "level": f.effective_severity.sarif_level,
                "message": {"text": text},
                "properties": {"security-severity": f.effective_severity.security_severity},
            }
            if r.kind == "dockerfile":
                region = {"startLine": f.line or 1}
                result["locations"] = [
                    {"physicalLocation": {"artifactLocation": {"uri": _sarif_uri(f.target)}, "region": region}}
                ]
            else:
                result["locations"] = [
                    {"logicalLocations": [{"name": r.target, "kind": "image"}]}
                    | (
                        {"physicalLocation": {"artifactLocation": {"uri": _sarif_uri(r.target)}}}
                        if r.summary.get("source") in ("docker-archive", "oci-layout")
                        else {}
                    )
                ]
                path = f.context.get("path")
                fp = f"{r.target}|{f.rule_id}|{path or f.message}"
                result["partialFingerprints"] = {"dockauditImage/v1": fp}
            results.append(result)
    ordered = sorted(used.values(), key=lambda r: r.id)
    index = {r.id: i for i, r in enumerate(ordered)}
    for res in results:
        res["ruleIndex"] = index[res["ruleId"]]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dockaudit",
                        "version": __version__,
                        "informationUri": "https://github.com/DaveyD347/docker-image-auditor",
                        "rules": [_rule_sarif(r) for r in ordered],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(reports: list[Report]) -> str:
    out = ["# dockaudit report", ""]
    total = {s.label: 0 for s in reversed(Severity)}
    for r in reports:
        for k, v in r.counts().items():
            total[k] += v
    out.append("| Target | Kind | " + " | ".join(f"{_ICONS[s]} {s.label.title()}" for s in reversed(Severity)) + " |")
    out.append("|---|---|" + "---:|" * len(Severity))
    for r in reports:
        counts = r.counts()
        status = " ⚠️ error" if r.error else ""
        out.append(
            f"| `{_md_escape(r.target)}`{status} | {r.kind} | "
            + " | ".join(str(counts[s.label]) for s in reversed(Severity))
            + " |"
        )
    out.append("")
    for r in reports:
        out.append(f"## `{_md_escape(r.target)}`")
        out.append("")
        if r.summary:
            out.append(" · ".join(f"**{k}:** {_md_escape(v)}" for k, v in r.summary.items()))
            out.append("")
        if r.error:
            out.append(f"> **Error:** {_md_escape(r.error)}")
            out.append("")
            continue
        if not r.findings:
            out.append("✅ No findings.")
            out.append("")
            continue
        loc_head = "Line" if r.kind == "dockerfile" else "Path"
        out.append(f"| Severity | Rule | {loc_head} | Finding |")
        out.append("|---|---|---|---|")
        for f in r.findings:
            sev = f.effective_severity
            loc = (
                str(f.line or "") if r.kind == "dockerfile" else f"`{f.context['path']}`" if "path" in f.context else ""
            )
            msg = _md_escape(f.message)
            if f.evidence:
                msg += f" `{_md_escape(f.evidence)}`"
            out.append(
                f"| {_ICONS[sev]} {sev.label} | [{f.rule_id}]({f.rule.help_uri}) {f.rule.title} | {loc} | {msg} |"
            )
        out.append("")
        fixes = dict.fromkeys(f.rule_id for f in r.findings)
        out.append("<details><summary>How to fix</summary>")
        out.append("")
        for rid in fixes:
            rule = REGISTRY.rules[rid]
            out.append(f"- **{rid} {rule.title}:** {rule.fix}")
        out.append("")
        out.append("</details>")
        out.append("")
    return "\n".join(out)


def _gh_escape(text: str, prop: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def render_github(reports: Iterable[Report]) -> str:
    """GitHub Actions workflow commands that annotate the Dockerfile lines."""
    lines = []
    for r in reports:
        for f in r.findings:
            sev = f.effective_severity
            level = "error" if sev >= Severity.HIGH else "warning" if sev == Severity.MEDIUM else "notice"
            title = _gh_escape(f"{f.rule_id} {f.rule.title}", prop=True)
            msg = _gh_escape(f.message + (f" ({f.evidence})" if f.evidence else ""))
            if r.kind == "dockerfile":
                lines.append(f"::{level} file={_gh_escape(f.target, True)},line={f.line or 1},title={title}::{msg}")
            else:
                lines.append(f"::{level} title={title}::{_gh_escape(r.target)}: {msg}")
    return "\n".join(lines) + ("\n" if lines else "")
