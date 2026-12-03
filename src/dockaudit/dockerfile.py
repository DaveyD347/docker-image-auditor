"""A small Dockerfile parser that keeps line numbers.

It follows the BuildKit frontend closely enough for linting:

* parser directives (``# syntax=``, ``# escape=``) at the top of the file,
* line continuations with the active escape character, including comment and
  blank lines inside a continued instruction,
* heredocs (``RUN <<EOF``, ``COPY <<-"EOF" /dst``), several per instruction,
* exec (JSON) form for RUN/CMD/ENTRYPOINT/COPY/ADD and friends,
* ``--flag=value`` options (``--from``, ``--chown``, ``--mount``, ``--platform``...),
* multi-stage builds, ``FROM ... AS name`` and ``ARG`` defaults used in ``FROM``.

Suppression comments are collected too: ``# dockaudit:ignore DF003`` on the
lines directly above an instruction, or ``# dockaudit:ignore-file DF005``
anywhere in the file.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

_DIRECTIVE = re.compile(r"^#\s*([a-zA-Z][a-zA-Z0-9_-]*)\s*=\s*(.*?)\s*$")
_HEREDOC = re.compile(r"<<(-?)([\"']?)([A-Za-z_][A-Za-z0-9_.-]*)\2")
_IGNORE = re.compile(r"dockaudit:ignore(-file)?\s*[=:]?\s*([A-Za-z0-9_,\s]+)", re.IGNORECASE)
_VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::?([-+])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))")

HEREDOC_INSTRUCTIONS = {"RUN", "COPY", "ADD"}
FLAG_INSTRUCTIONS = {"FROM", "RUN", "COPY", "ADD", "HEALTHCHECK"}


class DockerfileError(ValueError):
    pass


@dataclass
class Heredoc:
    name: str
    body: str
    strip_tabs: bool = False


@dataclass
class Instruction:
    keyword: str
    args: str  # text after the keyword and any --flags, continuations joined with a space
    line: int
    end_line: int
    flags: dict[str, list[str]] = field(default_factory=dict)
    heredocs: list[Heredoc] = field(default_factory=list)
    ignores: set[str] = field(default_factory=set)
    raw: str = ""

    @property
    def json_args(self) -> list[str] | None:
        """The exec-form argument list, or ``None`` for shell form."""
        text = self.args.strip()
        if not text.startswith("["):
            return None
        try:
            value = json.loads(text)
        except ValueError:
            return None
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return value
        return None

    def flag(self, name: str) -> str | None:
        values = self.flags.get(name)
        return values[-1] if values else None

    @property
    def text(self) -> str:
        """Arguments plus heredoc bodies: everything a RUN might execute."""
        if not self.heredocs:
            return self.args
        return self.args + "\n" + "\n".join(h.body for h in self.heredocs)

    def words(self) -> list[str]:
        """Shell-like split of the arguments (best effort; never raises)."""
        js = self.json_args
        if js is not None:
            return js
        try:
            return shlex.split(self.args, posix=True)
        except ValueError:
            return self.args.split()


@dataclass
class Stage:
    index: int
    base: str  # image reference with build args expanded
    base_raw: str
    name: str | None
    line: int
    from_instruction: Instruction
    instructions: list[Instruction] = field(default_factory=list)
    parent: int | None = None  # index of the stage this one is built FROM, if any
    unresolved: bool = False  # base used a variable we could not resolve

    @property
    def label(self) -> str:
        return self.name or f"stage {self.index + 1}"


@dataclass
class Dockerfile:
    path: str
    stages: list[Stage]
    global_args: dict[str, str | None]
    directives: dict[str, str]
    file_ignores: set[str]
    escape: str = "\\"
    preamble: list[Instruction] = field(default_factory=list)  # ARGs before the first FROM

    @property
    def final(self) -> Stage | None:
        return self.stages[-1] if self.stages else None

    def lineage(self, stage: Stage) -> list[Stage]:
        """The stage and every stage it is built FROM, base-most first."""
        chain = [stage]
        seen = {stage.index}
        while chain[0].parent is not None and chain[0].parent not in seen:
            parent = self.stages[chain[0].parent]
            seen.add(parent.index)
            chain.insert(0, parent)
        return chain

    def shipped(self) -> list[Stage]:
        """Stages whose layers end up in the final image (final stage + its FROM chain)."""
        return self.lineage(self.final) if self.final else []

    def instructions(self) -> list[Instruction]:
        out = list(self.preamble)
        for st in self.stages:
            out.append(st.from_instruction)
            out.extend(st.instructions)
        return out


def expand(text: str, env: dict[str, str | None]) -> tuple[str, bool]:
    """Expand ``$VAR``, ``${VAR}``, ``${VAR:-default}`` and ``${VAR:+alt}``.

    Returns the expanded text and whether any variable was left unresolved.
    """
    unresolved = False

    def sub(m: re.Match[str]) -> str:
        nonlocal unresolved
        name = m.group(1) or m.group(4)
        op, word = m.group(2), m.group(3)
        value = env.get(name)
        if op == "-":
            return value if value else (word or "")
        if op == "+":
            return (word or "") if value else ""
        if value is None:
            unresolved = True
            return ""
        return value

    return _VAR.sub(sub, text), unresolved


def _parse_flags(rest: str) -> tuple[dict[str, list[str]], str]:
    flags: dict[str, list[str]] = {}
    while True:
        stripped = rest.lstrip()
        if not stripped.startswith("--"):
            return flags, stripped
        m = re.match(r"--([A-Za-z][A-Za-z0-9-]*)(?:=(\"[^\"]*\"|'[^']*'|\S*))?(?:\s+|$)", stripped)
        if not m:
            return flags, stripped
        value = m.group(2)
        if value is None:
            value = "true"
        elif len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        flags.setdefault(m.group(1).lower(), []).append(value)
        rest = stripped[m.end() :]


def _is_comment(line: str) -> bool:
    return line.lstrip().startswith("#")


def parse(text: str, path: str = "Dockerfile", build_args: dict[str, str] | None = None) -> Dockerfile:
    if text.startswith("﻿"):
        text = text[1:]
    lines = text.splitlines()
    directives: dict[str, str] = {}
    i = 0
    # Parser directives: only at the very top, stop at the first other line.
    while i < len(lines):
        m = _DIRECTIVE.match(lines[i].strip())
        if not m or m.group(1).lower() not in ("syntax", "escape", "check"):
            break
        directives.setdefault(m.group(1).lower(), m.group(2))
        i += 1
    escape = directives.get("escape", "\\")
    if escape not in ("\\", "`"):
        raise DockerfileError(f"{path}: invalid escape directive {escape!r} (must be \\ or `)")

    instructions: list[Instruction] = []
    pending_ignores: set[str] = set()
    file_ignores: set[str] = set()

    def collect_ignore(comment: str) -> None:
        m = _IGNORE.search(comment)
        if not m:
            return
        ids = {tok.upper() for tok in re.split(r"[\s,]+", m.group(2)) if tok}
        (file_ignores if m.group(1) else pending_ignores).update(ids)

    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if _is_comment(line):
            collect_ignore(line)
            i += 1
            continue

        start = i
        parts: list[str] = []
        current = line
        while True:
            body = current.rstrip()
            if body.endswith(escape):
                parts.append(body[:-1])
                i += 1
                # Skip comments and blank lines inside the continuation.
                while i < len(lines) and (not lines[i].strip() or _is_comment(lines[i])):
                    if _is_comment(lines[i]):
                        collect_ignore(lines[i])
                    i += 1
                if i >= len(lines):
                    break
                current = lines[i]
                continue
            parts.append(body)
            break
        end = i
        i += 1
        logical = " ".join(p.strip() for p in parts if p.strip())
        m = re.match(r"([A-Za-z]+)(?:\s+|$)(.*)", logical, re.DOTALL)
        if not m:
            raise DockerfileError(f"{path}:{start + 1}: cannot parse line: {logical[:60]!r}")
        keyword = m.group(1).upper()
        rest = m.group(2)
        flags: dict[str, list[str]] = {}
        if keyword in FLAG_INSTRUCTIONS:
            flags, rest = _parse_flags(rest)

        heredocs: list[Heredoc] = []
        if keyword in HEREDOC_INSTRUCTIONS and rest.lstrip()[:1] != "[":
            for hm in _HEREDOC.finditer(rest):
                strip_tabs = hm.group(1) == "-"
                name = hm.group(3)
                body_lines: list[str] = []
                closed = False
                while i < len(lines):
                    candidate = lines[i].lstrip("\t") if strip_tabs else lines[i]
                    i += 1
                    if candidate.rstrip("\r") == name:
                        closed = True
                        break
                    body_lines.append(candidate)
                if not closed:
                    raise DockerfileError(f"{path}:{start + 1}: heredoc <<{name} is never closed")
                heredocs.append(Heredoc(name, "\n".join(body_lines), strip_tabs))
                end = i - 1

        instructions.append(
            Instruction(
                keyword=keyword,
                args=rest.strip(),
                line=start + 1,
                end_line=end + 1,
                flags=flags,
                heredocs=heredocs,
                ignores=set(pending_ignores),
                raw=logical,
            )
        )
        pending_ignores.clear()

    return _build(instructions, path, directives, file_ignores, escape, build_args or {})


def _build(
    instructions: list[Instruction],
    path: str,
    directives: dict[str, str],
    file_ignores: set[str],
    escape: str,
    build_args: dict[str, str],
) -> Dockerfile:
    global_args: dict[str, str | None] = {}
    preamble: list[Instruction] = []
    stages: list[Stage] = []
    names: dict[str, int] = {}
    for ins in instructions:
        if ins.keyword == "FROM":
            words = ins.args.split()
            if not words:
                raise DockerfileError(f"{path}:{ins.line}: FROM needs an image")
            base_raw = words[0]
            alias = None
            if len(words) >= 3 and words[1].lower() == "as":
                alias = words[2].lower()
            env = {**global_args, **{k: v for k, v in build_args.items()}}
            base, unresolved = expand(base_raw, env)
            parent = names.get(base.lower())
            stage = Stage(
                index=len(stages),
                base=base,
                base_raw=base_raw,
                name=alias,
                line=ins.line,
                from_instruction=ins,
                parent=parent,
                unresolved=unresolved or not base,
            )
            stages.append(stage)
            if alias:
                names[alias] = stage.index
            continue
        if not stages:
            if ins.keyword == "ARG":
                for name, value in parse_assignments(ins.args, allow_bare=True):
                    global_args[name] = build_args.get(name, value)
                preamble.append(ins)
                continue
            raise DockerfileError(f"{path}:{ins.line}: {ins.keyword} before the first FROM")
        stages[-1].instructions.append(ins)
    return Dockerfile(path, stages, global_args, directives, file_ignores, escape, preamble)


def parse_assignments(args: str, allow_bare: bool = False) -> list[tuple[str, str | None]]:
    """Parse ``ENV``/``ARG``/``LABEL`` style ``key=value`` lists.

    Supports quoted values, the legacy ``ENV key value`` form and (for ARG)
    names without a default.
    """
    try:
        tokens = shlex.split(args, posix=True)
    except ValueError:
        tokens = args.split()
    if not tokens:
        return []
    if "=" not in tokens[0]:
        if allow_bare:
            return [(t, None) for t in tokens if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", t)]
        # Legacy form: ENV KEY the rest of the line
        key, _, value = args.strip().partition(" ")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        return [(key, value)]
    out: list[tuple[str, str | None]] = []
    for tok in tokens:
        if "=" in tok:
            k, v = tok.split("=", 1)
            out.append((k, v))
        elif allow_bare:
            out.append((tok, None))
    return out


def parse_file(path: str | Path, build_args: dict[str, str] | None = None) -> Dockerfile:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise DockerfileError(f"{path}: {exc.strerror or exc}") from exc
    return parse(text, str(path), build_args)


def split_image_ref(ref: str) -> tuple[str, str | None, str | None]:
    """Split ``registry/repo:tag@sha256:...`` into (name, tag, digest)."""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    tag = None
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref, tag = ref.rsplit(":", 1)
    return ref, tag, digest
