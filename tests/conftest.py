from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from dockaudit.dockerfile import parse
from dockaudit.engine import Options, lint_dockerfile

# Fake credentials are assembled at run time so that the repository itself never
# contains strings that secret scanners (or GitHub push protection) flag.
FAKE = {
    "aws": "AKIA" + "Z7Q3" + "X9P2" + "L4M8" + "N1K6",
    "aws_secret": "wJalr" + "XUtnFEMI/K7MDENG/bPxRfi" + "CYzz9kq3Lm2x",
    "github": "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8",
    "npm": "np" + "m_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "slack": "xo" + "xb-" + "1234567890-abcdefghij",
    "stripe": "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "pem": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + "MIIEow" + "IBAAKCAQEA" * 6 + "\n-----END RSA PRIVATE KEY-----\n",
}


@pytest.fixture
def fake() -> dict[str, str]:
    return dict(FAKE)


def dockerfile(text: str):
    return parse(textwrap.dedent(text).lstrip("\n"), "Dockerfile")


def lint(text: str, context_dir: Path | None = None, **opts) -> list:
    options = Options(**opts)
    return lint_dockerfile(dockerfile(text), options, context_dir).findings


def ids(text: str, context_dir: Path | None = None, **opts) -> list[str]:
    return [f.rule_id for f in lint(text, context_dir, **opts)]


SECURE_TAIL = """
USER 10001
HEALTHCHECK CMD ["/app/healthcheck"]
"""
