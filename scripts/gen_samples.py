"""Regenerate docs/sample-* from the bundled examples: python scripts/gen_samples.py

Scans examples/insecure/Dockerfile, examples/hardened/Dockerfile and the two demo
images built by examples/build_demo_images.py. The clock is pinned so the
output is stable.
"""

from __future__ import annotations

import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "examples")]

from build_demo_images import hardened_spec, leaky_spec  # noqa: E402
from dockaudit.engine import Options, scan_dockerfile, scan_image  # noqa: E402
from dockaudit.image import load_archive  # noqa: E402
from dockaudit.report import render_json, render_markdown, render_sarif, render_text  # noqa: E402
from imagekit import write_docker_archive, write_oci_layout  # noqa: E402

NOW = datetime(2026, 12, 3, tzinfo=UTC)


def main() -> None:
    options = Options()
    options.image.now = NOW
    reports = []
    for rel in ("examples/insecure/Dockerfile", "examples/hardened/Dockerfile"):
        report = scan_dockerfile(ROOT / rel, options)
        report.target = rel
        for f in report.findings:
            f.target = rel
        reports.append(report)
    with tempfile.TemporaryDirectory() as tmp:
        leaky = write_docker_archive(leaky_spec(), Path(tmp) / "demo-leaky.tar", tag="acme/demo-api:latest")
        hardened = write_oci_layout(hardened_spec(), Path(tmp) / "demo-hardened.tar")
        for path, name in ((leaky, None), (hardened, "build/demo-hardened.tar")):
            image = load_archive(path)
            if name:
                image.reference = name
            reports.append(scan_image(image, options))
    docs = ROOT / "docs"
    (docs / "sample-output.txt").write_text(render_text(reports), encoding="utf-8")
    (docs / "sample-report.md").write_text(render_markdown(reports), encoding="utf-8")
    (docs / "sample-report.json").write_text(render_json(reports), encoding="utf-8")
    (docs / "sample-report.sarif").write_text(render_sarif(reports), encoding="utf-8")
    for r in reports:
        print(f"{r.target:<40} {len(r.findings):>3} finding(s)")


if __name__ == "__main__":
    main()
