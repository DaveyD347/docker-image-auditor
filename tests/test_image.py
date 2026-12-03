import gzip
import json
import tarfile
from datetime import UTC, datetime

import pytest

from conftest import FAKE
from dockaudit.image import ImageError, Layer, iter_layer, load_archive, select_manifest
from dockaudit.model import Severity
from dockaudit.rules_image import ImageScanOptions, audit_image
from imagekit import OPAQUE, ImageSpec, Step, layer_tar, write_docker_archive, write_oci_layout

NOW = datetime(2026, 12, 1, tzinfo=UTC)
GOOD_CONFIG = {"User": "10001", "Healthcheck": {"Test": ["CMD", "true"]}, "Env": ["PATH=/usr/bin"]}


def spec(*steps, config=None, created="2026-11-30T00:00:00Z"):
    return ImageSpec(list(steps), dict(GOOD_CONFIG if config is None else config), created=created)


def audit(img_spec, tmp_path, fmt="docker", **opts):
    path = tmp_path / "img.tar"
    if fmt == "docker":
        write_docker_archive(img_spec, path, tag=opts.pop("tag", "acme/app:1.0"))
    else:
        write_oci_layout(img_spec, path)
    image = load_archive(path)
    return audit_image(image, ImageScanOptions(now=NOW, **opts))


def rule_ids(report):
    return sorted(f.rule_id for f in report.findings)


BASE = Step("ADD rootfs /", {"/etc/os-release": "ID=debian\n", "/bin/sh": b"\x7fELF\x00\x00"})


# loading --------------------------------------------------------------------


def test_load_docker_archive(tmp_path):
    p = write_docker_archive(spec(BASE, Step("CMD x")), tmp_path / "a.tar", tag="acme/app:2.1")
    img = load_archive(p)
    assert img.reference == "acme/app:2.1" and img.repo_tags == ["acme/app:2.1"]
    assert len(img.layers) == 1 and img.platform == "linux/amd64"
    assert img.source == "docker-archive"


@pytest.mark.parametrize("compress", [True, False])
def test_load_oci_layout_tar(tmp_path, compress):
    p = write_oci_layout(spec(BASE), tmp_path / "o.tar", compress=compress)
    img = load_archive(p)
    assert img.source == "oci-layout" and img.digest.startswith("sha256:")
    paths = [e.path for e in iter_layer(img.layers[0])]
    assert "/etc/os-release" in paths


def test_load_oci_layout_directory(tmp_path):
    d = write_oci_layout(spec(BASE), tmp_path / "layout", as_dir=True)
    assert len(load_archive(d).layers) == 1


def test_oci_ref_name_with_repo_becomes_reference(tmp_path):
    p = write_oci_layout(spec(BASE), tmp_path / "o.tar", ref_name="ghcr.io/acme/app:3")
    assert load_archive(p).reference == "ghcr.io/acme/app:3"


def test_multi_platform_selection(tmp_path):
    amd = spec(BASE)
    arm = ImageSpec([BASE], dict(GOOD_CONFIG), architecture="arm64")
    p = write_oci_layout([amd, arm], tmp_path / "multi.tar")
    assert load_archive(p, platform="linux/arm64").config["architecture"] == "arm64"
    assert load_archive(p).config["architecture"] == "amd64"
    with pytest.raises(ImageError, match="available: linux/amd64, linux/arm64"):
        load_archive(p, platform="linux/s390x")


def test_select_manifest_skips_attestations():
    index = {
        "manifests": [
            {"digest": "sha256:a", "platform": {"os": "linux", "architecture": "amd64"}},
            {"digest": "sha256:b", "platform": {"os": "unknown", "architecture": "unknown"}},
        ]
    }
    assert select_manifest(index, "linux/amd64")["digest"] == "sha256:a"


def test_not_an_image(tmp_path):
    bad = tmp_path / "x.tar"
    with tarfile.open(bad, "w") as t:
        t.addfile(tarfile.TarInfo("hello"))
    with pytest.raises(ImageError, match="neither manifest.json"):
        load_archive(bad)
    (tmp_path / "junk.tar").write_bytes(b"not a tar")
    with pytest.raises(ImageError):
        load_archive(tmp_path / "junk.tar")
    with pytest.raises(ImageError, match="no such file"):
        load_archive(tmp_path / "missing.tar")


def test_iter_layer_whiteouts_and_types():
    data = layer_tar({"/a/gone": None, "/b": OPAQUE, "/link": ("symlink", "/a"), "/f": "x"})
    layer = Layer("sha256:x", lambda: __import__("io").BytesIO(gzip.compress(data)))
    entries = {(e.path, e.whiteout, e.type) for e in iter_layer(layer)}
    assert ("/a/gone", "file", "file") in entries
    assert ("/b", "opaque", "file") in entries
    assert ("/link", None, "symlink") in entries


def test_corrupt_layer(tmp_path):
    layer = Layer("sha256:bad", lambda: __import__("io").BytesIO(gzip.compress(b"x" * 600)[:40]))
    with pytest.raises(ImageError):
        list(iter_layer(layer))


# config rules -----------------------------------------------------------------


def test_clean_image(tmp_path):
    assert audit(spec(BASE), tmp_path).findings == []


@pytest.mark.parametrize("user", ["", "root", "0", "0:0"])
def test_img001_root(tmp_path, user):
    cfg = dict(GOOD_CONFIG, User=user)
    assert rule_ids(audit(spec(BASE, config=cfg), tmp_path)) == ["IMG001"]


def test_img002_healthcheck(tmp_path):
    cfg = {k: v for k, v in GOOD_CONFIG.items() if k != "Healthcheck"}
    assert rule_ids(audit(spec(BASE, config=cfg), tmp_path)) == ["IMG002"]
    cfg["Healthcheck"] = {"Test": ["NONE"]}
    assert "disabled" in audit(spec(BASE, config=cfg), tmp_path).findings[0].message


def test_img003_latest_tag(tmp_path):
    assert rule_ids(audit(spec(BASE), tmp_path, tag="acme/app:latest")) == ["IMG003"]
    assert rule_ids(audit(spec(BASE), tmp_path, tag="acme/app")) == ["IMG003"]
    assert rule_ids(audit(spec(BASE), tmp_path, tag=None)) == []


def test_img004_env(tmp_path):
    cfg = dict(
        GOOD_CONFIG,
        Env=[
            "PATH=/bin",
            "DB_PASSWORD=hunter2hunter2",
            "PASSWORD_FILE=/run/secrets/x",
            f"BOOT={FAKE['github']}",
            "API_KEY=",
            "SECRET_DIR=/x",
        ],
    )
    report = audit(spec(BASE, config=cfg), tmp_path)
    found = [(f.rule_id, f.effective_severity) for f in report.findings]
    assert found == [("IMG004", Severity.CRITICAL), ("IMG004", Severity.HIGH)]
    assert all(FAKE["github"] not in (f.evidence or "") for f in report.findings)


def test_img005_history(tmp_path):
    steps = [
        BASE,
        Step("RUN |2 NPM_TOKEN=abc123secret VERSION=1 /bin/sh -c npm ci"),
        Step(f"RUN /bin/sh -c curl -H 'Authorization: {FAKE['github']}' https://api.github.com"),
        Step("RUN |1 VERSION=2 /bin/sh -c make"),
    ]
    report = audit(spec(*steps), tmp_path)
    assert [(f.rule_id, f.effective_severity) for f in report.findings] == [
        ("IMG005", Severity.CRITICAL),
        ("IMG005", Severity.HIGH),
    ]
    assert "NPM_TOKEN" in report.findings[1].message


def test_img009_ssh(tmp_path):
    cfg = dict(GOOD_CONFIG, ExposedPorts={"22/tcp": {}, "8080/tcp": {}})
    assert rule_ids(audit(spec(BASE, config=cfg), tmp_path)) == ["IMG009"]


def test_img010_age(tmp_path):
    assert rule_ids(audit(spec(BASE, created="2025-01-01T00:00:00Z"), tmp_path)) == ["IMG010"]
    assert rule_ids(audit(spec(BASE, created="1970-01-01T00:00:00Z"), tmp_path)) == []
    assert rule_ids(audit(spec(BASE, created="2025-01-01T00:00:00Z"), tmp_path, max_age_days=0)) == []
    assert rule_ids(audit(spec(BASE, created="2025-01-01T00:00:00Z"), tmp_path, max_age_days=999)) == []


# layer rules -------------------------------------------------------------------


@pytest.mark.parametrize("fmt", ["docker", "oci"])
def test_img006_credential_file(tmp_path, fmt):
    s = spec(BASE, Step("COPY . /app", {"/app/.env": "DEBUG=1\n", "/app/main.py": "print(1)\n"}))
    report = audit(s, tmp_path, fmt=fmt)
    assert rule_ids(report) == ["IMG006"]
    assert report.findings[0].context["path"] == "/app/.env"
    assert "layer 2/2 (COPY . /app)" in report.findings[0].message


def test_img007_secret_content(tmp_path):
    s = spec(BASE, Step("COPY cfg /etc/app", {"/etc/app/settings.yaml": f"token: {FAKE['github']}\n"}))
    report = audit(s, tmp_path)
    assert rule_ids(report) == ["IMG007"]
    assert FAKE["github"] not in report.findings[0].evidence


def test_img007_combined_with_file_kind(tmp_path):
    s = spec(BASE, Step("COPY", {"/root/.aws/credentials": f"aws_access_key_id = {FAKE['aws']}\n"}))
    report = audit(s, tmp_path)
    assert rule_ids(report) == ["IMG007"]
    assert "AWS credentials file containing an AWS access key ID" in report.findings[0].message


def test_img008_deleted_file(tmp_path, fake):
    s = spec(
        BASE,
        Step("COPY id_rsa /root/.ssh/id_rsa", {"/root/.ssh/id_rsa": fake["pem"]}),
        Step("RUN rm /root/.ssh/id_rsa", {"/root/.ssh/id_rsa": None}),
    )
    report = audit(s, tmp_path)
    assert rule_ids(report) == ["IMG008"]
    f = report.findings[0]
    assert "deleted in layer 3" in f.message and f.context["layer"] == "2"


def test_img008_deleted_parent_directory(tmp_path):
    s = spec(BASE, Step("COPY", {"/root/.aws/credentials": "x"}), Step("RUN rm -rf /root/.aws", {"/root/.aws": None}))
    assert rule_ids(audit(s, tmp_path)) == ["IMG008"]


def test_img008_opaque_directory(tmp_path):
    s = spec(BASE, Step("COPY", {"/app/.env": "A=1"}), Step("RUN", {"/app": OPAQUE, "/app/main.py": "x"}))
    report = audit(s, tmp_path)
    assert rule_ids(report) == ["IMG008"] and "directory replaced" in report.findings[0].message


def test_img008_overwritten_with_safe_content(tmp_path):
    s = spec(
        BASE,
        Step("COPY", {"/app/config.yml": f"key: {FAKE['stripe']}\n"}),
        Step("RUN sed", {"/app/config.yml": "key: ${STRIPE_KEY}\n"}),
    )
    report = audit(s, tmp_path)
    assert rule_ids(report) == ["IMG008"] and "overwritten" in report.findings[0].message


def test_overwritten_secret_reports_both_layers(tmp_path):
    s = spec(BASE, Step("A", {"/app/.env": "A=1"}), Step("B", {"/app/.env": "A=2"}))
    assert rule_ids(audit(s, tmp_path)) == ["IMG006", "IMG008"]


def test_same_layer_whiteout_does_not_hide(tmp_path):
    s = spec(BASE, Step("COPY", {"/app/.env": "A=1", "/app/.wh.other": None}))
    assert rule_ids(audit(s, tmp_path)) == ["IMG006"]


def test_allow_paths_and_binaries(tmp_path, fake):
    s = spec(
        BASE,
        Step(
            "pip install",
            {
                "/usr/lib/python3/site-packages/cryptography/tests/key.pem": fake["pem"],
                "/usr/share/doc/x/README": fake["pem"],
                "/app/blob.bin": b"\x00\x01" + fake["pem"].encode(),
                "/app/vendor/fixture.txt": fake["pem"],
            },
        ),
    )
    report = audit(s, tmp_path, allow_paths=["*/tests/*", "/usr/share/doc/*", "/app/vendor/*"])
    assert report.findings == []


def test_max_file_size(tmp_path, fake):
    big = "x" * 2048 + "\n" + fake["github"]
    s = spec(BASE, Step("COPY", {"/app/big.txt": big}))
    assert rule_ids(audit(s, tmp_path)) == ["IMG007"]
    assert rule_ids(audit(s, tmp_path, max_file_size=1024)) == []


def test_scan_layers_off(tmp_path):
    s = spec(BASE, Step("COPY", {"/app/.env": "A=1"}))
    report = audit(s, tmp_path, scan_layers=False)
    assert report.findings == [] and "files scanned" not in report.summary


def test_history_in_layer_label_is_scrubbed(tmp_path):
    s = spec(BASE, Step(f"RUN |1 GITHUB_TOKEN={FAKE['github']} /bin/sh -c make", {"/app/.env": "A=1"}))
    report = audit(s, tmp_path)
    for f in report.findings:
        assert FAKE["github"] not in f.message


def test_summary(tmp_path):
    report = audit(spec(BASE), tmp_path)
    assert report.summary["user"] == "10001"
    assert report.summary["layers"] == "1"
    assert report.summary["files scanned"] == "2 of 2" or report.summary["files scanned"].endswith("of 2")


def test_docker_archive_symlinked_layer(tmp_path):
    p = write_docker_archive(spec(BASE), tmp_path / "a.tar")
    # Re-pack with the layer behind a symlink, as `docker save` does for shared layers.
    with tarfile.open(p) as src:
        members = [(m, src.extractfile(m).read() if m.isfile() else None) for m in src.getmembers()]
    manifest = json.loads(next(d for m, d in members if m.name == "manifest.json"))
    real = manifest[0]["Layers"][0]
    manifest[0]["Layers"] = ["alias/layer.tar"]
    out = tmp_path / "b.tar"
    with tarfile.open(out, "w") as dst:
        for m, d in members:
            if m.name == "manifest.json":
                d = json.dumps(manifest).encode()
                m.size = len(d)
            dst.addfile(m, __import__("io").BytesIO(d) if d is not None else None)
        link = tarfile.TarInfo("alias/layer.tar")
        link.type = tarfile.SYMTYPE
        link.linkname = "../" + real
        dst.addfile(link)
    img = load_archive(out)
    assert any(e.path == "/etc/os-release" for e in iter_layer(img.layers[0]))
