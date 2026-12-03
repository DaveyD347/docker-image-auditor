"""Pull an image straight from an OCI / Docker registry (no Docker daemon).

Implements just enough of the distribution API for auditing: anonymous or
basic-auth bearer tokens, manifest lists / OCI indexes with platform
selection, and blob downloads that are streamed to temporary files and checked
against their sha256 digest.

Credentials can be supplied with ``DOCKAUDIT_REGISTRY_USER`` and
``DOCKAUDIT_REGISTRY_PASSWORD``. Authorization headers are never forwarded on
redirects (blob downloads redirect to CDNs with pre-signed URLs).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from .image import (
    DOCKER_LIST,
    DOCKER_MANIFEST,
    INDEX_TYPES,
    OCI_INDEX,
    OCI_MANIFEST,
    Image,
    ImageError,
    Layer,
    select_manifest,
)

DOCKER_HUB = "registry-1.docker.io"
ACCEPT = ", ".join([OCI_INDEX, DOCKER_LIST, OCI_MANIFEST, DOCKER_MANIFEST])
USER_AGENT = "dockaudit (+https://github.com/DaveyD347/docker-image-auditor)"
_DIGEST = re.compile(r"^sha256:[a-f0-9]{64}$")


@dataclass(frozen=True)
class Reference:
    registry: str
    repository: str
    tag: str | None
    digest: str | None

    @property
    def ref(self) -> str:
        return self.digest or self.tag or "latest"

    def __str__(self) -> str:
        host = "" if self.registry == DOCKER_HUB else self.registry + "/"
        repo = self.repository
        if host == "" and repo.startswith("library/"):
            repo = repo[len("library/") :]
        out = host + repo
        if self.tag:
            out += ":" + self.tag
        if self.digest:
            out += "@" + self.digest
        return out


def parse_reference(ref: str) -> Reference:
    """Parse ``[registry/]repo[:tag][@digest]`` the way the Docker CLI does."""
    if not ref or any(c.isspace() for c in ref):
        raise ImageError(f"invalid image reference {ref!r}")
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
        if not _DIGEST.match(digest):
            raise ImageError(f"unsupported digest {digest!r} (expected sha256:<64 hex>)")
    first, _, rest = ref.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = DOCKER_HUB, ref
    if registry in ("docker.io", "index.docker.io"):
        registry = DOCKER_HUB
    tag = None
    if ":" in path.rsplit("/", 1)[-1]:
        path, tag = path.rsplit(":", 1)
    if registry == DOCKER_HUB and "/" not in path:
        path = "library/" + path
    if not re.fullmatch(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*", path):
        raise ImageError(f"invalid repository name {path!r}")
    if tag is None and digest is None:
        tag = "latest"
    return Reference(registry, path, tag, digest)


def _is_local(host: str) -> bool:
    name = host.rsplit(":", 1)[0] if not host.startswith("[") else host
    return name in ("localhost", "127.0.0.1", "[::1]")


def _parse_challenge(header: str) -> tuple[str, dict[str, str]]:
    scheme, _, params = header.strip().partition(" ")
    return scheme.lower(), {k.lower(): v for k, v in re.findall(r'(\w+)="([^"]*)"', params)}


class RegistryClient:
    def __init__(
        self,
        username: str | None = None,
        password: str | None = None,
        timeout: float = 60.0,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self.username = username if username is not None else os.environ.get("DOCKAUDIT_REGISTRY_USER")
        self.password = password if password is not None else os.environ.get("DOCKAUDIT_REGISTRY_PASSWORD")
        self.timeout = timeout
        self.opener = opener or urllib.request.build_opener()
        self._tokens: dict[tuple[str, str], str] = {}
        self._tmp = tempfile.TemporaryDirectory(prefix="dockaudit-")

    def close(self) -> None:
        self._tmp.cleanup()

    def __enter__(self) -> RegistryClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- HTTP ------------------------------------------------------------------

    def _base(self, registry: str) -> str:
        return ("http://" if _is_local(registry) else "https://") + registry

    def _request(self, ref: Reference, path: str, accept: str | None = None) -> IO[bytes]:
        url = f"{self._base(ref.registry)}/v2/{ref.repository}/{path}"
        key = (ref.registry, ref.repository)
        for attempt in range(2):
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            if accept:
                req.add_header("Accept", accept)
            token = self._tokens.get(key)
            if token:
                # Unredirected: never forwarded to the CDN a blob request redirects to.
                req.add_unredirected_header("Authorization", token)
            try:
                return self.opener.open(req, timeout=self.timeout)
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and attempt == 0:
                    challenge = exc.headers.get("WWW-Authenticate", "")
                    exc.close()
                    self._tokens[key] = self._authenticate(challenge, ref)
                    continue
                body = exc.read(300).decode("utf-8", "replace")
                exc.close()
                raise ImageError(f"{ref}: registry returned HTTP {exc.code} for {path} {_error_text(body)}") from None
            except urllib.error.URLError as exc:
                raise ImageError(f"{ref}: cannot reach {ref.registry} ({exc.reason})") from None
        raise ImageError(f"{ref}: authentication failed")

    def _authenticate(self, challenge: str, ref: Reference) -> str:
        scheme, params = _parse_challenge(challenge)
        basic = None
        if self.username and self.password:
            basic = "Basic " + base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
        if scheme == "basic":
            if not basic:
                raise ImageError(f"{ref}: registry requires credentials (set DOCKAUDIT_REGISTRY_USER/PASSWORD)")
            return basic
        if scheme != "bearer" or "realm" not in params:
            raise ImageError(f"{ref}: unsupported auth challenge {challenge!r}")
        realm = params["realm"]
        if urllib.parse.urlparse(realm).scheme != "https" and not _is_local(urllib.parse.urlparse(realm).netloc):
            raise ImageError(f"{ref}: refusing non-HTTPS token endpoint {realm}")
        query = {
            "service": params.get("service", ""),
            "scope": params.get("scope") or f"repository:{ref.repository}:pull",
        }
        url = realm + ("&" if "?" in realm else "?") + urllib.parse.urlencode({k: v for k, v in query.items() if v})
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        if basic:
            req.add_unredirected_header("Authorization", basic)
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                data = json.load(resp)
        except urllib.error.HTTPError as exc:
            exc.close()
            if exc.code in (401, 403):
                raise ImageError(
                    f"{ref}: access denied (private image? set DOCKAUDIT_REGISTRY_USER/PASSWORD)"
                ) from None
            raise ImageError(f"{ref}: token request failed with HTTP {exc.code}") from None
        except (urllib.error.URLError, ValueError) as exc:
            raise ImageError(f"{ref}: token request failed ({exc})") from None
        token = data.get("token") or data.get("access_token")
        if not token:
            raise ImageError(f"{ref}: token endpoint returned no token")
        return "Bearer " + token

    # -- API -------------------------------------------------------------------

    def get_manifest(self, ref: Reference, reference: str | None = None) -> tuple[dict, str, str]:
        """Return (manifest JSON, media type, digest)."""
        target = reference or ref.ref
        with self._request(ref, f"manifests/{target}", ACCEPT) as resp:
            raw = resp.read(8 << 20)
            media = (resp.headers.get("Content-Type") or "").split(";")[0].strip()
            digest = resp.headers.get("Docker-Content-Digest") or ("sha256:" + hashlib.sha256(raw).hexdigest())
        if target.startswith("sha256:") and "sha256:" + hashlib.sha256(raw).hexdigest() != target:
            raise ImageError(f"{ref}: manifest digest mismatch for {target}")
        try:
            data = json.loads(raw)
        except ValueError:
            raise ImageError(f"{ref}: manifest is not JSON") from None
        return data, data.get("mediaType") or media, digest

    def fetch_blob(self, ref: Reference, digest: str) -> Path:
        if not _DIGEST.match(digest):
            raise ImageError(f"{ref}: unsupported blob digest {digest}")
        dest = Path(self._tmp.name) / digest.replace(":", "_")
        if dest.exists():
            return dest
        h = hashlib.sha256()
        partial = dest.with_suffix(".part")
        with self._request(ref, f"blobs/{digest}") as resp, partial.open("wb") as out:
            while chunk := resp.read(1 << 20):
                h.update(chunk)
                out.write(chunk)
        if "sha256:" + h.hexdigest() != digest:
            partial.unlink(missing_ok=True)
            raise ImageError(f"{ref}: blob {digest[:19]} failed digest verification")
        shutil.move(partial, dest)
        return dest

    def pull(self, reference: str, platform: str = "linux/amd64") -> Image:
        ref = parse_reference(reference)
        manifest, media, digest = self.get_manifest(ref)
        top_digest = digest  # what `repo@digest` pins: the index for multi-arch images
        for _ in range(3):
            if media in INDEX_TYPES or "manifests" in manifest:
                desc = select_manifest(manifest, platform)
                manifest, media, _ = self.get_manifest(ref, desc["digest"])
                continue
            break
        if "config" not in manifest:
            raise ImageError(f"{ref}: unsupported manifest type {media or manifest.get('schemaVersion')}")
        config_path = self.fetch_blob(ref, manifest["config"]["digest"])
        config = json.loads(config_path.read_text(encoding="utf-8"))
        layers = []
        for d in manifest.get("layers") or []:
            layers.append(Layer(d["digest"], _lazy_blob(self, ref, d["digest"]), d.get("size"), d.get("mediaType")))
        return Image(str(ref), config, layers, [], digest=top_digest, source="registry")


def _lazy_blob(client: RegistryClient, ref: Reference, digest: str):
    def opener() -> IO[bytes]:
        return client.fetch_blob(ref, digest).open("rb")

    return opener


def _error_text(body: str) -> str:
    try:
        errors = json.loads(body).get("errors") or []
        if errors:
            return "(" + "; ".join(e.get("message", e.get("code", "")) for e in errors) + ")"
    except (ValueError, AttributeError):
        pass
    return ""
