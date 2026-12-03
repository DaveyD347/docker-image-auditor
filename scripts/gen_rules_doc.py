"""Regenerate docs/rules.md from the rule registry: python scripts/gen_rules_doc.py"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from dockaudit import engine  # noqa: E402,F401  (registers every rule)
from dockaudit.model import REGISTRY  # noqa: E402

HEADER = """# Rule reference

Generated from the rule registry by `scripts/gen_rules_doc.py`. Run `dockaudit explain <ID>` for the same text in
your terminal. CIS references are to the [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker).

Suppress a Dockerfile rule for one instruction with a comment on the line above it
(`# dockaudit:ignore DF004`), for the whole file with `# dockaudit:ignore-file DF005`, or everywhere with
`skip = ["DF005"]` in `.dockaudit.toml`.
"""


def main() -> None:
    out = [HEADER]
    for kind, title in (("dockerfile", "Dockerfile rules"), ("image", "Image rules")):
        rules = sorted((r for r in REGISTRY.rules.values() if r.kind == kind), key=lambda r: r.id)
        out.append(f"## {title}\n")
        out.append("| ID | Rule | Severity | CIS |")
        out.append("|---|---|---|---|")
        for r in rules:
            out.append(f"| [`{r.id}`](#{r.id.lower()}) | {r.title} | {r.severity.label} | {r.cis or '–'} |")
        out.append("")
        for r in rules:
            out.append(f"### {r.id}")
            out.append("")
            cis = f" · **CIS Docker Benchmark:** {r.cis}" if r.cis else ""
            out.append(f"**{r.title}** · **Severity:** {r.severity.label}{cis}")
            out.append("")
            out.append(r.description)
            out.append("")
            out.append(f"**Fix:** {r.fix}")
            out.append("")
    (ROOT / "docs" / "rules.md").write_text("\n".join(out), encoding="utf-8")


if __name__ == "__main__":
    main()
