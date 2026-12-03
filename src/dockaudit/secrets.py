"""Secret detection shared by the Dockerfile and image checks.

Three kinds of signal:

* ``find_secrets`` matches well-known credential formats (AWS keys, private key
  blocks, GitHub/GitLab/Slack/Stripe tokens, passwords embedded in URLs...).
  These patterns are specific enough to report with high confidence.
* ``is_secret_name`` decides whether an environment variable or build argument
  *name* suggests it holds a credential (``DB_PASSWORD``, ``NPM_TOKEN``...).
* ``sensitive_file_kind`` recognises files that are credentials by their path
  (SSH private keys, ``.env``, ``.aws/credentials``, ``.npmrc``...).

Matched values are always redacted before they reach a report.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretMatch:
    kind: str
    value: str
    start: int

    @property
    def redacted(self) -> str:
        return redact(self.value)


def redact(value: str) -> str:
    """Keep just enough of a secret to recognise it: ``AKIA************MPLE``."""
    value = value.strip()
    if value.startswith("-----BEGIN"):
        return value.split("\n", 1)[0].strip()
    if len(value) <= 8:
        return "*" * len(value)
    keep = 4 if len(value) >= 16 else 2
    return value[:keep] + "*" * (len(value) - 2 * keep) + value[-keep:]


_PATTERNS: list[tuple[str, str]] = [
    ("AWS access key ID", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    (
        "AWS secret access key",
        r"(?i)aws_?secret_?access_?key[\"']?\s*[:=]\s*[\"']?(?P<v>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])",
    ),
    # A header alone is often just documentation; require a line of key material after it.
    (
        "private key",
        r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[ \t]*\r?\n"
        r"(?:[A-Za-z][A-Za-z0-9-]*:[^\n]*\r?\n|[ \t]*\r?\n){0,4}[A-Za-z0-9+/=]{40,}",
    ),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    ("GitHub fine-grained token", r"\bgithub_pat_[A-Za-z0-9_]{70,255}\b"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    ("Slack token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    ("Stripe live key", r"\b[rs]k_live_[A-Za-z0-9]{20,}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b"),
    ("Anthropic API key", r"\bsk-ant-(?:api|admin)\d\d-[A-Za-z0-9_\-]{80,}\b"),
    ("OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b"),
    ("SendGrid API key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    (
        "npm auth token",
        r"(?m)_authToken\s*=\s*(?P<v>(?!\$\{?[A-Za-z_])(?=[^\s\"']*\d)[A-Za-z0-9_\-+/=.:]{16,})(?![^\s\"'])",
    ),
    (
        "Docker registry auth",
        r"\"auth\"\s*:\s*\"(?P<v>[A-Za-z0-9+/]{12,}={0,2})\"",
    ),
    (
        "password in URL",
        r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@\"'$]{1,64}:(?P<v>[^\s:/@\"'$]{3,128})@[A-Za-z0-9.\-\[]",
    ),
]

_COMPILED = [(kind, re.compile(rx)) for kind, rx in _PATTERNS]

# Obvious placeholders that are not worth reporting from a URL or config value.
_PLACEHOLDERS = {"password", "passwd", "pass", "secret", "changeme", "xxx", "xxxx", "****", "pwd", "token"}


def find_secrets(text: str, limit: int = 20) -> list[SecretMatch]:
    """Return credential-shaped strings found in ``text`` (at most ``limit``)."""
    out: list[SecretMatch] = []
    seen: set[tuple[str, str]] = set()
    for kind, rx in _COMPILED:
        for m in rx.finditer(text):
            value = m.group("v") if "v" in rx.groupindex else m.group(0)
            if kind in ("password in URL", "npm auth token") and value.lower().strip("<>{}") in _PLACEHOLDERS:
                continue
            key = (kind, value)
            if key in seen:
                continue
            seen.add(key)
            out.append(SecretMatch(kind, value, m.start()))
            if len(out) >= limit:
                return out
    return out


_SECRET_NAME = re.compile(
    r"(?i)(?:^|_|-)(?:passw(?:or)?d|passwd|pwd|secret|secrets|token|apikey|api_key|"
    r"access_?key|private_?key|secret_?key|client_?secret|credentials?|creds|auth|authtoken|"
    r"auth_?token|session_?key|signing_?key|encryption_?key|master_?key|dsn|connection_?string|conn_?str)"
    r"(?:$|_|-)"
)

# Names that mention a secret but hold something else (a path, a flag, a public id...).
_SAFE_SUFFIX = re.compile(
    r"(?i)(?:_|-)(?:file|path|dir|directory|url_path|host|hostname|port|user|username|login|"
    r"endpoint|region|name|id|type|header|expiry|expires|ttl|timeout|length|len|enabled|"
    r"enable|disabled|mode|version|format|method|algorithm|algo|issuer|audience|scope|scopes|"
    r"realm|policy|provider|location|ref|arn|count|max|min|size)$"
)


def is_secret_name(name: str) -> bool:
    """True when an ENV/ARG name looks like it holds a credential."""
    if not _SECRET_NAME.search(name):
        return False
    return not _SAFE_SUFFIX.search(name)


@dataclass(frozen=True)
class SensitiveFile:
    pattern: str
    kind: str
    content_check: str | None = None  # regex the content must match (None = path alone is enough)


# Patterns are matched against the full POSIX path (fnmatch, case-sensitive) and
# against the base name.
SENSITIVE_FILES: list[SensitiveFile] = [
    SensitiveFile("id_rsa", "SSH private key"),
    SensitiveFile("id_dsa", "SSH private key"),
    SensitiveFile("id_ecdsa", "SSH private key"),
    SensitiveFile("id_ed25519", "SSH private key"),
    SensitiveFile("*/.ssh/*_key", "SSH private key"),
    SensitiveFile("*/ssh_host_*_key", "SSH host private key"),
    SensitiveFile(".env", "dotenv file"),
    SensitiveFile(".env.*", "dotenv file"),
    SensitiveFile("*/.aws/credentials", "AWS credentials file"),
    SensitiveFile("*/.aws/config", "AWS config file", r"(?i)aws_secret_access_key|aws_session_token"),
    SensitiveFile(".npmrc", "npm config file", r"_auth(?:Token)?\s*="),
    SensitiveFile(".pypirc", "PyPI credentials", r"(?i)password\s*[:=]"),
    SensitiveFile(".git-credentials", "git credentials store"),
    SensitiveFile(".netrc", "netrc credentials", r"(?i)\bpassword\b"),
    SensitiveFile("*/.docker/config.json", "Docker registry credentials", r"\"auth\"\s*:"),
    SensitiveFile("*/.kube/config", "kubeconfig", r"(?i)token:|client-key-data:|password:"),
    SensitiveFile("kubeconfig", "kubeconfig", r"(?i)token:|client-key-data:|password:"),
    SensitiveFile("*.p12", "PKCS#12 key store"),
    SensitiveFile("*.pfx", "PKCS#12 key store"),
    SensitiveFile("*.jks", "Java key store"),
    SensitiveFile("*.keystore", "Java key store"),
    SensitiveFile("*.key", "private key file", r"PRIVATE KEY"),
    SensitiveFile("*.pem", "private key file", r"PRIVATE KEY"),
    SensitiveFile("*/.git/config", "git repository metadata"),
    SensitiveFile(".htpasswd", "htpasswd file"),
    SensitiveFile("terraform.tfstate", "Terraform state (contains secrets)"),
    SensitiveFile("*.tfvars", "Terraform variables", r"(?i)(password|secret|token|key)\s*="),
    SensitiveFile("credentials.json", "service credentials", r"(?i)private_key|client_secret|refresh_token"),
    SensitiveFile("*service-account*.json", "cloud service account key", r"\"private_key\""),
]

# Dotenv templates are meant to be committed.
_DOTENV_TEMPLATES = (".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults")


def sensitive_file_kind(path: str, content: bytes | None = None) -> str | None:
    """Return a description when ``path`` names a credential file.

    When a pattern needs a content check and ``content`` is ``None`` the file is
    treated as a *possible* match (used for Dockerfile COPY sources, where the
    file is not available) only if ``content_optional`` patterns allow it.
    """
    path = path.replace("\\", "/")
    base = path.rsplit("/", 1)[-1]
    if base in _DOTENV_TEMPLATES or base.endswith(".pub"):
        return None
    for sf in SENSITIVE_FILES:
        pat = sf.pattern
        hit = fnmatch.fnmatchcase(base, pat) if "/" not in pat else fnmatch.fnmatchcase("/" + path.lstrip("/"), pat)
        if not hit:
            continue
        if sf.content_check is not None:
            if content is None:
                return None
            if not re.search(sf.content_check, content.decode("latin-1")):
                return None
        return sf.kind
    return None


# For Dockerfile COPY/ADD sources we cannot look inside the file, so only the
# patterns that are sensitive by name alone apply, plus a few names that are
# almost always credentials in a build context.
_COPY_SOURCE_PATTERNS: list[tuple[str, str]] = [
    (sf.pattern.rsplit("/", 1)[-1] if sf.pattern.startswith("*/") else sf.pattern, sf.kind)
    for sf in SENSITIVE_FILES
    if sf.content_check is None or sf.pattern in (".npmrc", ".pypirc", ".netrc", "*.key", "*.pem", "*.tfvars")
]
_COPY_SOURCE_DIRS = {".ssh": "SSH directory", ".aws": "AWS credentials directory", ".git": "git repository metadata"}


def sensitive_copy_source(src: str) -> str | None:
    """Describe a COPY/ADD source that names a credential file or directory."""
    src = src.replace("\\", "/").rstrip("/")
    if not src or src in (".", "./"):
        return None
    parts = [p for p in src.split("/") if p not in ("", ".")]
    for part in parts:
        if part in _COPY_SOURCE_DIRS:
            return _COPY_SOURCE_DIRS[part]
    base = parts[-1] if parts else src
    if base in _DOTENV_TEMPLATES or base.endswith(".pub"):
        return None
    for pat, kind in _COPY_SOURCE_PATTERNS:
        if fnmatch.fnmatchcase(base, pat):
            if pat in ("*.pem", "*.key"):
                return "key or certificate file (may contain a private key)"
            return kind
    return None


_BUILD_ARGS = re.compile(r"^((?:RUN\s+)?\|(\d+)\s+)(.*)$", re.DOTALL)


def scrub(text: str) -> str:
    """Redact credential-shaped strings (and secret-named build args) in ``text``."""
    for m in sorted(find_secrets(text, limit=50), key=lambda m: -len(m.value)):
        text = text.replace(m.value, m.redacted)
    bm = _BUILD_ARGS.match(text)
    if bm:
        count = int(bm.group(2))
        rest = bm.group(3)
        for name, value in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)=(\S*)", rest)[:count]:
            if value and is_secret_name(name):
                rest = rest.replace(f"{name}={value}", f"{name}={redact(value)}", 1)
        text = bm.group(1) + rest
    return text


def article(word: str) -> str:
    vowel_sound = word[:1].lower() in "aeiou" or word.split(" ", 1)[0] in ("npm", "SSH", "RSA", "SendGrid")
    return ("an " if vowel_sound and not word.startswith("SendGrid") else "a ") + word
