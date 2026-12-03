"""Registry client tests against an in-process fake registry (no network)."""

import gzip
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from dockaudit.image import ImageError
from dockaudit.registry import DOCKER_HUB, RegistryClient, parse_reference
from dockaudit.rules_image import ImageScanOptions, audit_image
from imagekit import ImageSpec, Step, layer_tar


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class FakeRegistry:
    """Serves one repository, `acme/app`, behind bearer-token auth.

    Blob requests redirect to a second "CDN" server, which records whether an
    Authorization header leaked through the redirect.
    """

    def __init__(self, files=None, tamper=False, private=False):
        self.blobs: dict[str, bytes] = {}
        self.manifests: dict[str, tuple[bytes, str]] = {}
        self.cdn_auth_headers: list[str | None] = []
        self.token_requests: list[str] = []
        self.private = private
        layer = gzip.compress(layer_tar(files or {"/app/.env": "A=1\n", "/etc/os-release": "ID=x\n"}))
        config = json.dumps(
            {
                "architecture": "amd64",
                "os": "linux",
                "created": "2026-11-30T00:00:00Z",
                "config": {"User": "", "Env": ["PATH=/bin"]},
                "rootfs": {"type": "layers", "diff_ids": []},
                "history": [{"created_by": "COPY . /app"}],
            }
        ).encode()
        self.blobs[sha(config)] = config
        self.blobs[sha(layer)] = b"corrupted" + layer if tamper else layer
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha(config)},
                "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha(layer)}],
            }
        ).encode()
        mt = "application/vnd.oci.image.manifest.v1+json"
        self.manifests[sha(manifest)] = (manifest, mt)
        index = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "digest": "sha256:" + "0" * 64,
                        "mediaType": mt,
                        "platform": {"os": "linux", "architecture": "arm64"},
                    },
                    {"digest": sha(manifest), "mediaType": mt, "platform": {"os": "linux", "architecture": "amd64"}},
                ],
            }
        ).encode()
        self.manifests["1.0"] = (index, "application/vnd.oci.image.index.v1+json")
        self.manifests[sha(index)] = self.manifests["1.0"]
        self.index_digest = sha(index)

    def start(self):
        reg = self

        class CDN(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                reg.cdn_auth_headers.append(self.headers.get("Authorization"))
                digest = self.path.rsplit("/", 1)[-1]
                data = reg.blobs.get(digest)
                if data is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        class API(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, body, headers=None):
                data = json.dumps(body).encode()
                self.send_response(code)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path.startswith("/token"):
                    reg.token_requests.append(self.path)
                    if reg.private and self.headers.get("Authorization") is None:
                        self._json(401, {"details": "nope"})
                        return
                    self._json(200, {"token": "tok123"})
                    return
                if self.headers.get("Authorization") != "Bearer tok123":
                    challenge = (
                        f'Bearer realm="http://{self.server.server_address[0]}:{self.server.server_address[1]}/token",'
                        'service="fake",scope="repository:acme/app:pull"'
                    )
                    self._json(401, {"errors": [{"code": "UNAUTHORIZED"}]}, {"WWW-Authenticate": challenge})
                    return
                prefix = "/v2/acme/app/"
                if not self.path.startswith(prefix):
                    self._json(404, {"errors": [{"code": "NAME_UNKNOWN", "message": "repository name not known"}]})
                    return
                rest = self.path[len(prefix) :]
                if rest.startswith("manifests/"):
                    ref = rest.split("/", 1)[1]
                    if ref not in reg.manifests:
                        self._json(404, {"errors": [{"code": "MANIFEST_UNKNOWN", "message": "manifest unknown"}]})
                        return
                    data, mt = reg.manifests[ref]
                    self.send_response(200)
                    self.send_header("Content-Type", mt)
                    self.send_header("Docker-Content-Digest", sha(data))
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if rest.startswith("blobs/"):
                    self.send_response(307)
                    self.send_header("Location", f"http://127.0.0.1:{reg.cdn.server_address[1]}/{rest}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._json(404, {})

        self.cdn = ThreadingHTTPServer(("127.0.0.1", 0), CDN)
        self.api = ThreadingHTTPServer(("127.0.0.1", 0), API)
        for srv in (self.cdn, self.api):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.host = f"localhost:{self.api.server_address[1]}"
        return self

    def stop(self):
        for srv in (self.cdn, self.api):
            srv.shutdown()
            srv.server_close()


@pytest.fixture
def registry():
    reg = FakeRegistry().start()
    yield reg
    reg.stop()


def test_pull_and_audit(registry):
    with RegistryClient(username="", password="") as client:
        image = client.pull(f"{registry.host}/acme/app:1.0")
        report = audit_image(image, ImageScanOptions(max_age_days=0))
    assert image.digest == registry.index_digest
    assert image.source == "registry"
    assert {f.rule_id for f in report.findings} == {"IMG001", "IMG002", "IMG006"}


def test_token_is_not_forwarded_to_cdn(registry):
    with RegistryClient(username="", password="") as client:
        image = client.pull(f"{registry.host}/acme/app:1.0")
        with image.layers[0].open() as f:
            f.read()
    assert registry.cdn_auth_headers and all(h is None for h in registry.cdn_auth_headers)
    assert len(registry.token_requests) == 1
    assert "scope=repository%3Aacme%2Fapp%3Apull" in registry.token_requests[0]


def test_pull_by_digest(registry):
    with RegistryClient(username="", password="") as client:
        image = client.pull(f"{registry.host}/acme/app@{registry.index_digest}")
    assert image.config["architecture"] == "amd64"


def test_platform_not_available(registry):
    with (
        RegistryClient(username="", password="") as client,
        pytest.raises(ImageError, match="no manifest for platform"),
    ):
        client.pull(f"{registry.host}/acme/app:1.0", platform="linux/ppc64le")


def test_missing_manifest(registry):
    with (
        RegistryClient(username="", password="") as client,
        pytest.raises(ImageError, match="HTTP 404.*manifest unknown"),
    ):
        client.pull(f"{registry.host}/acme/app:2.0")


def test_blob_digest_verification():
    reg = FakeRegistry(tamper=True).start()
    try:
        with RegistryClient(username="", password="") as client:
            image = client.pull(f"{reg.host}/acme/app:1.0")
            with pytest.raises(ImageError, match="digest verification"):
                image.layers[0].open()
    finally:
        reg.stop()


def test_private_repo_needs_credentials():
    reg = FakeRegistry(private=True).start()
    try:
        with RegistryClient(username="", password="") as client, pytest.raises(ImageError, match="access denied"):
            client.pull(f"{reg.host}/acme/app:1.0")
        with RegistryClient(username="dave", password="pw") as client:
            assert client.pull(f"{reg.host}/acme/app:1.0").layers
    finally:
        reg.stop()


def test_unreachable_registry():
    with RegistryClient(username="", password="", timeout=2) as client, pytest.raises(ImageError, match="cannot reach"):
        client.pull("localhost:1/acme/app:1.0")


@pytest.mark.parametrize(
    "ref,expected",
    [
        ("alpine", (DOCKER_HUB, "library/alpine", "latest", None)),
        ("alpine:3.20", (DOCKER_HUB, "library/alpine", "3.20", None)),
        ("docker.io/bitnami/redis:7", (DOCKER_HUB, "bitnami/redis", "7", None)),
        ("ghcr.io/acme/app", ("ghcr.io", "acme/app", "latest", None)),
        ("localhost:5000/app:dev", ("localhost:5000", "app", "dev", None)),
        ("quay.io/a/b@sha256:" + "a" * 64, ("quay.io", "a/b", None, "sha256:" + "a" * 64)),
    ],
)
def test_parse_reference(ref, expected):
    r = parse_reference(ref)
    assert (r.registry, r.repository, r.tag, r.digest) == expected


def test_reference_str_round_trip():
    assert str(parse_reference("alpine:3.20")) == "alpine:3.20"
    assert str(parse_reference("ghcr.io/acme/app:1")) == "ghcr.io/acme/app:1"


@pytest.mark.parametrize("ref", ["", "UPPER/case", "a b", "alpine@sha1:abc", "acme//app"])
def test_invalid_references(ref):
    with pytest.raises(ImageError):
        parse_reference(ref)


def test_imagespec_helper_is_importable():
    assert ImageSpec([Step("x", {})]).steps
