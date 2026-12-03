import pytest

from conftest import dockerfile
from dockaudit.dockerfile import DockerfileError, expand, parse, parse_assignments, split_image_ref


def test_basic_instructions_and_lines():
    df = dockerfile(
        """
        # comment
        FROM python:3.13-slim AS base

        RUN pip install flask
        CMD ["python", "app.py"]
        """
    )
    assert len(df.stages) == 1
    st = df.stages[0]
    assert (st.base, st.name, st.line) == ("python:3.13-slim", "base", 2)
    assert [(i.keyword, i.line) for i in st.instructions] == [("RUN", 4), ("CMD", 5)]
    assert st.instructions[1].json_args == ["python", "app.py"]


def test_keywords_are_case_insensitive():
    df = dockerfile("from alpine:3.20\nrun echo hi\n")
    assert df.stages[0].instructions[0].keyword == "RUN"


def test_line_continuation_with_comments_and_blank_lines():
    df = dockerfile(
        """
        FROM alpine:3.20
        RUN apk add --no-cache \\
            # a comment inside the continuation
            curl \\

            git
        USER app
        """
    )
    run = df.stages[0].instructions[0]
    assert run.args == "apk add --no-cache curl git"
    assert (run.line, run.end_line) == (2, 6)
    assert df.stages[0].instructions[1].line == 7


def test_escape_directive_backtick():
    df = parse("# escape=`\nFROM mcr.microsoft.com/windows/servercore:ltsc2022\nRUN dir `\n  C:\\\\\n", "Dockerfile")
    assert df.escape == "`"
    assert df.stages[0].instructions[0].args.startswith("dir")


def test_invalid_escape_directive():
    with pytest.raises(DockerfileError):
        parse("# escape=x\nFROM alpine\n")


def test_directive_only_at_top():
    df = parse("FROM alpine\n# escape=`\nRUN echo \\\n hi\n")
    assert df.escape == "\\"
    assert df.stages[0].instructions[0].args == "echo hi"


def test_syntax_directive_recorded():
    df = parse("# syntax=docker/dockerfile:1.7\nFROM alpine\n")
    assert df.directives["syntax"] == "docker/dockerfile:1.7"


def test_heredoc_body_is_captured():
    df = dockerfile(
        """
        FROM alpine:3.20
        RUN <<EOF
        set -e
        curl -k https://example.com
        EOF
        USER app
        """
    )
    run, user = df.stages[0].instructions
    assert run.heredocs[0].name == "EOF"
    assert "curl -k" in run.text
    assert user.keyword == "USER" and user.line == 6


def test_heredoc_quoted_and_dash_and_multiple():
    df = parse('FROM alpine\nCOPY <<-"A" /a <<B /b\n\tone\n\tA\ntwo\nB\nUSER x\n')
    copy = df.stages[0].instructions[0]
    assert [h.name for h in copy.heredocs] == ["A", "B"]
    assert copy.heredocs[0].body == "one"
    assert copy.heredocs[1].body == "two"


def test_unclosed_heredoc_is_an_error():
    with pytest.raises(DockerfileError, match="never closed"):
        parse("FROM alpine\nRUN <<EOF\necho hi\n")


def test_flags_are_parsed():
    df = dockerfile(
        """
        FROM --platform=$BUILDPLATFORM golang:1.23 AS build
        FROM alpine:3.20
        COPY --from=build --chown=app:app /out/app /app
        RUN --mount=type=secret,id=tok --mount=type=cache,target=/root/.cache make
        """
    )
    assert df.stages[0].from_instruction.flags["platform"] == ["$BUILDPLATFORM"]
    copy, run = df.stages[1].instructions
    assert copy.flag("from") == "build" and copy.flag("chown") == "app:app"
    assert copy.args == "/out/app /app"
    assert run.flags["mount"] == ["type=secret,id=tok", "type=cache,target=/root/.cache"]
    assert run.args == "make"


def test_stage_parents_and_lineage():
    df = dockerfile(
        """
        FROM node:22 AS deps
        FROM deps AS build
        FROM nginx:1.27 AS web
        FROM build
        """
    )
    assert [s.parent for s in df.stages] == [None, 0, None, 1]
    assert [s.index for s in df.shipped()] == [0, 1, 3]


def test_global_args_expand_in_from():
    df = dockerfile(
        """
        ARG PY=3.13
        ARG VARIANT
        FROM python:${PY}-slim
        FROM python:${VARIANT}
        """
    )
    assert df.stages[0].base == "python:3.13-slim"
    assert df.stages[1].unresolved


def test_build_arg_override():
    df = parse("ARG TAG=1\nFROM alpine:${TAG}\n", build_args={"TAG": "3.20"})
    assert df.stages[0].base == "alpine:3.20"


def test_instruction_before_from_is_an_error():
    with pytest.raises(DockerfileError):
        parse("RUN echo hi\nFROM alpine\n")


def test_ignore_comments():
    df = dockerfile(
        """
        # dockaudit:ignore-file DF005
        # dockaudit:ignore=DF003,DF004
        FROM node
        RUN echo
        """
    )
    assert df.file_ignores == {"DF005"}
    assert df.stages[0].from_instruction.ignores == {"DF003", "DF004"}
    assert df.stages[0].instructions[0].ignores == set()


def test_bom_is_ignored():
    assert parse("\ufeffFROM alpine\n").stages[0].base == "alpine"


@pytest.mark.parametrize(
    "text,env,expected",
    [
        ("$A-${B}", {"A": "1", "B": "2"}, ("1-2", False)),
        ("${A:-x}", {}, ("x", False)),
        ("${A:+y}", {"A": "1"}, ("y", False)),
        ("${A:+y}", {}, ("", False)),
        ("$MISSING", {}, ("", True)),
    ],
)
def test_expand(text, env, expected):
    assert expand(text, env) == expected


def test_parse_assignments_forms():
    assert parse_assignments('A=1 B="two words" C=') == [("A", "1"), ("B", "two words"), ("C", "")]
    assert parse_assignments("KEY the value") == [("KEY", "the value")]
    assert parse_assignments("TOKEN", allow_bare=True) == [("TOKEN", None)]


@pytest.mark.parametrize(
    "ref,expected",
    [
        ("alpine", ("alpine", None, None)),
        ("alpine:3.20", ("alpine", "3.20", None)),
        ("localhost:5000/app", ("localhost:5000/app", None, None)),
        ("localhost:5000/app:1", ("localhost:5000/app", "1", None)),
        ("a/b@sha256:abc", ("a/b", None, "sha256:abc")),
    ],
)
def test_split_image_ref(ref, expected):
    assert split_image_ref(ref) == expected
