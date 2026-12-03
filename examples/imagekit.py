"""Build small OCI / docker-save image archives in pure Python.

Used by the test suite and by ``build_demo_images.py``. A layer is a dict of
``path -> content`` where content is ``bytes``/``str`` (a file), ``None`` (a
whiteout that deletes the path), ``"<opaque>"`` (an opaque-directory marker)
or a ``("symlink", target)`` tuple.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

OPAQUE = "<opaque>"


@dataclass
class Step:
    created_by: str
    files: dict[str, object] | None = None  # None = metadata-only step (empty_layer)


@dataclass
class ImageSpec:
    steps: list[Step]
    config: dict = field(default_factory=dict)
    created: str = "2026-11-30T12:00:00Z"
    architecture: str = "amd64"
    os: str = "linux"


def layer_tar(files: dict[str, object]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        dirs: set[str] = set()
        for path in sorted(files):
            rel = path.lstrip("/")
            parts = rel.split("/")
            for i in range(1, len(parts)):
                d = "/".join(parts[:i])
                if d not in dirs:
                    dirs.add(d)
                    info = tarfile.TarInfo(d)
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    tar.addfile(info)
            content = files[path]
            parent, _, base = rel.rpartition("/")
            prefix = parent + "/" if parent else ""
            if content is None:
                info = tarfile.TarInfo(prefix + ".wh." + base)
                info.size = 0
                tar.addfile(info, io.BytesIO(b""))
            elif content == OPAQUE:
                if rel not in dirs:
                    dirs.add(rel)
                    info = tarfile.TarInfo(rel)
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o755
                    tar.addfile(info)
                info = tarfile.TarInfo(rel + "/.wh..wh..opq")
                tar.addfile(info, io.BytesIO(b""))
            elif isinstance(content, tuple) and content[0] == "symlink":
                info = tarfile.TarInfo(rel)
                info.type = tarfile.SYMTYPE
                info.linkname = content[1]
                tar.addfile(info)
            else:
                data = content.encode() if isinstance(content, str) else bytes(content)  # type: ignore[arg-type]
                info = tarfile.TarInfo(rel)
                info.size = len(data)
                info.mode = 0o600 if "/.ssh/" in path or base.startswith(".") else 0o644
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _config(spec: ImageSpec, diff_ids: list[str]) -> dict:
    history = []
    for step in spec.steps:
        h = {"created": spec.created, "created_by": step.created_by}
        if step.files is None:
            h["empty_layer"] = True
        history.append(h)
    return {
        "architecture": spec.architecture,
        "os": spec.os,
        "created": spec.created,
        "config": spec.config,
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
        "history": history,
    }


def _add(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def write_docker_archive(spec: ImageSpec, path: str | Path, tag: str | None = "demo/app:1.0") -> Path:
    """Write a classic ``docker save`` tarball."""
    layers = [layer_tar(s.files) for s in spec.steps if s.files is not None]
    diff_ids = [_digest(lt) for lt in layers]
    config = json.dumps(_config(spec, diff_ids)).encode()
    cfg_name = hashlib.sha256(config).hexdigest() + ".json"
    path = Path(path)
    with tarfile.open(path, "w") as tar:
        names = []
        for lt, did in zip(layers, diff_ids, strict=True):
            name = did.split(":")[1] + "/layer.tar"
            _add(tar, name, lt)
            names.append(name)
        _add(tar, cfg_name, config)
        manifest = [{"Config": cfg_name, "RepoTags": [tag] if tag else None, "Layers": names}]
        _add(tar, "manifest.json", json.dumps(manifest).encode())
    return path


def write_oci_layout(
    spec: ImageSpec | list[ImageSpec],
    path: str | Path,
    ref_name: str | None = "1.0",
    compress: bool = True,
    as_dir: bool = False,
) -> Path:
    """Write an OCI image layout (tar, or a directory with ``as_dir``).

    Passing several specs produces a multi-platform index.
    """
    specs = spec if isinstance(spec, list) else [spec]
    blobs: dict[str, bytes] = {}

    def blob(data: bytes) -> str:
        d = _digest(data)
        blobs[d] = data
        return d

    manifests = []
    for s in specs:
        raw_layers = [layer_tar(st.files) for st in s.steps if st.files is not None]
        diff_ids = [_digest(lt) for lt in raw_layers]
        layer_descs = []
        for lt in raw_layers:
            data = gzip.compress(lt, mtime=0) if compress else lt
            media = "application/vnd.oci.image.layer.v1.tar" + ("+gzip" if compress else "")
            layer_descs.append({"mediaType": media, "digest": blob(data), "size": len(data)})
        cfg = json.dumps(_config(s, diff_ids)).encode()
        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": blob(cfg), "size": len(cfg)},
            "layers": layer_descs,
        }
        mdata = json.dumps(manifest).encode()
        manifests.append(
            {
                "mediaType": manifest["mediaType"],
                "digest": blob(mdata),
                "size": len(mdata),
                "platform": {"architecture": s.architecture, "os": s.os},
            }
        )
    if len(manifests) > 1:
        idx = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": manifests}
        idata = json.dumps(idx).encode()
        top = [{"mediaType": idx["mediaType"], "digest": blob(idata), "size": len(idata)}]
    else:
        top = manifests
    if ref_name:
        top[0]["annotations"] = {"org.opencontainers.image.ref.name": ref_name}
    index = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": top})
    layout = json.dumps({"imageLayoutVersion": "1.0.0"})
    path = Path(path)
    if as_dir:
        (path / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
        for d, data in blobs.items():
            (path / "blobs" / "sha256" / d.split(":")[1]).write_bytes(data)
        (path / "index.json").write_text(index)
        (path / "oci-layout").write_text(layout)
        return path
    with tarfile.open(path, "w") as tar:
        _add(tar, "oci-layout", layout.encode())
        _add(tar, "index.json", index.encode())
        for d, data in blobs.items():
            _add(tar, "blobs/sha256/" + d.split(":")[1], data)
    return path
