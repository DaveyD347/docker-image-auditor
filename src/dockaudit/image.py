"""Read container images without a Docker daemon.

Supported sources:

* ``docker save`` archives (``manifest.json`` + config + layer tarballs), in
  both the classic layout and the OCI-flavoured layout Docker 25+ writes,
* OCI image layouts (``oci-layout`` + ``index.json``), as a tar or a directory,
  including multi-platform indexes,
* a registry, through :mod:`dockaudit.registry`, which produces the same
  :class:`Image` object.

Layers can be uncompressed, gzip or (on Python 3.14+) zstd compressed. They are
streamed, never extracted to disk.
"""

from __future__ import annotations

import gzip
import io
import json
import tarfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
INDEX_TYPES = {OCI_INDEX, DOCKER_LIST}


class ImageError(ValueError):
    pass


@dataclass
class Layer:
    """One filesystem layer; ``open`` returns a binary stream of its (possibly compressed) tar."""

    digest: str
    open: Callable[[], IO[bytes]]
    size: int | None = None
    media_type: str | None = None


@dataclass
class HistoryEntry:
    created_by: str
    empty_layer: bool
    created: str | None = None
    comment: str | None = None


@dataclass
class Image:
    reference: str
    config: dict
    layers: list[Layer]
    repo_tags: list[str] = field(default_factory=list)
    digest: str | None = None
    source: str = "archive"

    @property
    def runtime(self) -> dict:
        return self.config.get("config") or self.config.get("Config") or {}

    @property
    def history(self) -> list[HistoryEntry]:
        out = []
        for h in self.config.get("history") or []:
            out.append(
                HistoryEntry(
                    created_by=h.get("created_by", ""),
                    empty_layer=bool(h.get("empty_layer")),
                    created=h.get("created"),
                    comment=h.get("comment"),
                )
            )
        return out

    def layer_history(self) -> list[HistoryEntry | None]:
        """The history entry that produced each layer (``None`` when unknown)."""
        entries = [h for h in self.history if not h.empty_layer]
        if len(entries) != len(self.layers):
            # History is optional and sometimes truncated; align from the end.
            pad = len(self.layers) - len(entries)
            if pad > 0:
                return [None] * pad + entries  # type: ignore[list-item]
            return entries[-len(self.layers) :] if self.layers else []  # type: ignore[return-value]
        return entries  # type: ignore[return-value]

    @property
    def platform(self) -> str:
        os_ = self.config.get("os", "?")
        arch = self.config.get("architecture", "?")
        variant = self.config.get("variant")
        return f"{os_}/{arch}" + (f"/{variant}" if variant else "")


# ----------------------------------------------------------------------- archives


class _Archive:
    """Uniform access to members of an image tarball or a layout directory."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.is_dir = path.is_dir()
        self._tar: tarfile.TarFile | None = None
        self._members: dict[str, tarfile.TarInfo] = {}
        if not self.is_dir:
            try:
                self._tar = tarfile.open(path, mode="r:*")
            except (tarfile.TarError, OSError) as exc:
                raise ImageError(f"{path}: not a readable image archive ({exc})") from exc
            for m in self._tar.getmembers():
                self._members[_normpath(m.name)] = m

    def exists(self, name: str) -> bool:
        if self.is_dir:
            return (self.path / name).is_file()
        return _normpath(name) in self._members

    def open(self, name: str) -> IO[bytes]:
        if self.is_dir:
            target = (self.path / name).resolve()
            if self.path.resolve() not in target.parents:
                raise ImageError(f"{name}: path escapes the image layout")
            return target.open("rb")
        assert self._tar is not None
        name = _normpath(name)
        member = self._members.get(name)
        if member is None:
            raise ImageError(f"{self.path}: missing {name}")
        # Follow a symlink (docker save links duplicate layers).
        hops = 0
        while member.issym() or member.islnk():
            hops += 1
            link = member.linkname
            if member.issym():
                link = str(Path(name).parent / link)
            link = _normpath(link)
            member = self._members.get(link)
            if member is None or hops > 8:
                raise ImageError(f"{self.path}: broken link for {name}")
            name = link
        f = self._tar.extractfile(member)
        if f is None:
            raise ImageError(f"{self.path}: {name} is not a file")
        return f

    def read_json(self, name: str) -> dict | list:
        with self.open(name) as f:
            try:
                return json.load(f)
            except ValueError as exc:
                raise ImageError(f"{self.path}: {name} is not valid JSON") from exc


def _normpath(p: str) -> str:
    parts: list[str] = []
    for part in p.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/".join(parts)


def _blob_path(digest: str) -> str:
    algo, _, hexd = digest.partition(":")
    return f"blobs/{algo}/{hexd}"


def parse_platform(value: str) -> tuple[str, str, str | None]:
    parts = value.split("/")
    if len(parts) < 2:
        raise ImageError(f"invalid platform {value!r} (expected os/arch[/variant])")
    return parts[0], parts[1], parts[2] if len(parts) > 2 else None


def select_manifest(index: dict, platform: str) -> dict:
    """Pick the manifest descriptor for ``platform`` from an image index."""
    want_os, want_arch, want_variant = parse_platform(platform)
    candidates = []
    for desc in index.get("manifests") or []:
        plat = desc.get("platform") or {}
        if (
            plat.get("os") == "unknown"
            or (desc.get("annotations") or {}).get("vnd.docker.reference.type") == "attestation-manifest"
        ):
            continue  # BuildKit attestation manifests
        candidates.append(desc)
        if plat.get("os") == want_os and plat.get("architecture") == want_arch:
            if want_variant is None or plat.get("variant") == want_variant:
                return desc
    if len(candidates) == 1 and not (candidates[0].get("platform")):
        return candidates[0]
    available = sorted(
        "/".join(
            filter(
                None,
                [
                    d.get("platform", {}).get("os"),
                    d.get("platform", {}).get("architecture"),
                    d.get("platform", {}).get("variant"),
                ],
            )
        )
        for d in candidates
    )
    raise ImageError(f"no manifest for platform {platform} (available: {', '.join(available) or 'none'})")


def load_archive(path: str | Path, platform: str = "linux/amd64", reference: str | None = None) -> Image:
    """Load an image from a ``docker save`` tarball or an OCI layout (tar or directory)."""
    p = Path(path)
    if not p.exists():
        raise ImageError(f"{path}: no such file or directory")
    ar = _Archive(p)
    ref = reference or p.name

    if ar.exists("manifest.json"):
        manifest = ar.read_json("manifest.json")
        if not isinstance(manifest, list) or not manifest:
            raise ImageError(f"{path}: manifest.json is empty")
        entry = manifest[0]
        if len(manifest) > 1 and reference:
            for m in manifest:
                if reference in (m.get("RepoTags") or []):
                    entry = m
                    break
        config = ar.read_json(entry["Config"])
        layers = [_archive_layer(ar, name) for name in entry.get("Layers") or []]
        tags = entry.get("RepoTags") or []
        return Image(reference or (tags[0] if tags else p.name), config, layers, tags, source="docker-archive")

    if ar.exists("index.json"):
        index = ar.read_json("index.json")
        tags = []
        for d in index.get("manifests") or []:
            ann = d.get("annotations") or {}
            name = ann.get("io.containerd.image.name") or ann.get("org.opencontainers.image.ref.name")
            # A bare ref.name ("1.0") is only a tag within the layout, not an image reference.
            if name and ("/" in name or ":" in name):
                tags.append(name)
        desc = select_manifest(index, platform) if len(index.get("manifests") or []) != 1 else index["manifests"][0]
        for _ in range(4):  # nested indexes
            if desc.get("mediaType") in INDEX_TYPES:
                desc = select_manifest(ar.read_json(_blob_path(desc["digest"])), platform)
                continue
            break
        manifest = ar.read_json(_blob_path(desc["digest"]))
        if manifest.get("mediaType") in INDEX_TYPES or "manifests" in manifest:
            manifest_desc = select_manifest(manifest, platform)
            manifest = ar.read_json(_blob_path(manifest_desc["digest"]))
        config = ar.read_json(_blob_path(manifest["config"]["digest"]))
        layers = [
            _archive_layer(ar, _blob_path(d["digest"]), d["digest"], d.get("size"), d.get("mediaType"))
            for d in manifest.get("layers") or []
        ]
        name = ref
        if not reference and tags:
            name = tags[0]
        return Image(name, config, layers, tags, digest=desc.get("digest"), source="oci-layout")

    raise ImageError(f"{path}: neither manifest.json (docker save) nor index.json (OCI layout) found")


def _archive_layer(
    ar: _Archive, name: str, digest: str | None = None, size: int | None = None, media_type: str | None = None
) -> Layer:
    return Layer(digest or name, lambda: ar.open(name), size, media_type)


# ------------------------------------------------------------------ layer reading


@dataclass
class LayerEntry:
    path: str  # absolute POSIX path inside the image, e.g. /etc/passwd
    type: str  # "file", "dir", "symlink", "hardlink", "other"
    mode: int
    size: int
    uid: int
    gid: int
    linkname: str = ""
    whiteout: str | None = None  # "file" for .wh.<name>, "opaque" for .wh..wh..opq
    read: Callable[[int], bytes] | None = None


def _decompress(stream: IO[bytes]) -> IO[bytes]:
    head = stream.read(4)
    rest = _Prefixed(head, stream)
    if head[:2] == b"\x1f\x8b":
        return gzip.GzipFile(fileobj=rest)  # type: ignore[return-value]
    if head == b"\x28\xb5\x2f\xfd":
        try:
            from compression import zstd  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ImageError("zstd-compressed layer needs Python 3.14+") from exc
        return zstd.ZstdFile(rest)  # type: ignore[return-value]
    return rest  # type: ignore[return-value]


class _Prefixed(io.RawIOBase):
    """A read-only stream that replays a few already-consumed bytes first."""

    def __init__(self, prefix: bytes, stream: IO[bytes]) -> None:
        self._prefix = prefix
        self._stream = stream

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[no-untyped-def]
        n = len(b)
        if self._prefix:
            chunk = self._prefix[:n]
            self._prefix = self._prefix[n:]
        else:
            chunk = self._stream.read(n)
        b[: len(chunk)] = chunk
        return len(chunk)


@contextmanager
def open_layer(layer: Layer) -> Iterator[tarfile.TarFile]:
    raw = layer.open()
    try:
        stream = io.BufferedReader(_decompress(raw), buffer_size=1 << 20)  # type: ignore[arg-type]
        try:
            tar = tarfile.open(fileobj=stream, mode="r|")
        except tarfile.TarError as exc:
            raise ImageError(f"layer {layer.digest[:19]}: not a tar archive ({exc})") from exc
        try:
            yield tar
        finally:
            tar.close()
    finally:
        raw.close()


def iter_layer(layer: Layer) -> Iterator[LayerEntry]:
    """Yield the entries of one layer, in archive order.

    ``entry.read(n)`` returns up to ``n`` bytes of a regular file's content and
    is only valid until the next entry is requested.
    """
    with open_layer(layer) as tar:
        try:
            for m in tar:
                name = _normpath(m.name)
                if not name:
                    continue
                parent, _, base = name.rpartition("/")
                whiteout = None
                if base == ".wh..wh..opq":
                    whiteout = "opaque"
                    name = parent
                elif base.startswith(".wh."):
                    whiteout = "file"
                    name = (parent + "/" if parent else "") + base[4:]
                if m.isreg():
                    kind = "file"
                elif m.isdir():
                    kind = "dir"
                elif m.issym():
                    kind = "symlink"
                elif m.islnk():
                    kind = "hardlink"
                else:
                    kind = "other"
                reader = None
                if m.isreg() and whiteout is None:
                    member = m

                    def reader(n: int, member: tarfile.TarInfo = member) -> bytes:
                        f = tar.extractfile(member)
                        return f.read(n) if f else b""

                yield LayerEntry(
                    path="/" + name,
                    type=kind,
                    mode=m.mode,
                    size=m.size,
                    uid=m.uid,
                    gid=m.gid,
                    linkname=m.linkname,
                    whiteout=whiteout,
                    read=reader,
                )
        except (tarfile.TarError, EOFError, OSError, gzip.BadGzipFile) as exc:
            raise ImageError(f"layer {layer.digest[:19]}: corrupt or truncated ({exc})") from exc
