import io
import json
from pathlib import Path

import pytest

from build_demo_images import hardened_spec, leaky_spec
from dockaudit import __version__
from dockaudit.cli import main
from imagekit import write_docker_archive, write_oci_layout

ROOT = Path(__file__).resolve().parent.parent
INSECURE = ROOT / "examples" / "insecure" / "Dockerfile"
HARDENED = ROOT / "examples" / "hardened" / "Dockerfile"


@pytest.fixture(autouse=True)
def _no_ci_env(monkeypatch):
    for var in ("GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT", "NO_COLOR"):
        monkeypatch.delenv(var, raising=False)


def run(capsys, *args):
    code = main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out


def test_insecure_example_fails(capsys):
    code, out, _ = run(capsys, str(INSECURE))
    assert code == 1
    for rid in ("DF001", "DF003", "DF007", "DF016", "DF012", "DF011", "DF014", "DF017"):
        assert rid in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out  # always redacted


def test_hardened_example_is_clean_even_at_low(capsys):
    code, out, _ = run(capsys, "file", str(HARDENED), "--fail-on", "low")
    assert code == 0 and "no findings" in out


def test_directory_discovery(capsys, tmp_path):
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "Dockerfile.prod").write_text("FROM node\n")
    (tmp_path / "api.Dockerfile").write_text("FROM node\n")
    (tmp_path / "Dockerfile.dockerignore").write_text("x\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "Dockerfile").write_text("FROM node\n")
    code, out, _ = run(capsys, str(tmp_path), "-f", "json")
    targets = sorted(Path(t["target"]).name for t in json.loads(out)["targets"])
    assert targets == ["Dockerfile.prod", "api.Dockerfile"]


def test_exclude(capsys, tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "Dockerfile").write_text("FROM node\n")
    code, _, err = run(capsys, str(tmp_path), "--exclude", "*/a/*")
    assert code == 2 and "no Dockerfiles found" in err


def test_fail_on_levels(capsys, tmp_path):
    df = tmp_path / "Dockerfile"
    df.write_text("FROM python:3.13-slim\nUSER 1\nHEALTHCHECK CMD true\n")  # only DF004 (low)
    assert run(capsys, str(df))[0] == 0
    assert run(capsys, str(df), "--fail-on", "low")[0] == 1
    df.write_text("FROM node\n")
    assert run(capsys, str(df), "--fail-on", "none")[0] == 0


def test_stdin(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("FROM node\nUSER root\n"))
    code, out, _ = run(capsys, "file", "-", "-f", "json")
    data = json.loads(out)
    assert data["targets"][0]["target"] == "<stdin>"
    assert {f["rule"] for f in data["targets"][0]["findings"]} >= {"DF002", "DF003"}


def test_missing_path(capsys):
    code, _, err = run(capsys, "does/not/exist")
    assert code == 2 and "no such file" in err


def test_parse_error_exit_2(capsys, tmp_path):
    df = tmp_path / "Dockerfile"
    df.write_text("RUN echo before from\n")
    code, out, err = run(capsys, str(df))
    assert code == 2 and "before the first FROM" in err


def test_skip_only_and_unknown_rule(capsys):
    code, out, _ = run(capsys, str(INSECURE), "--only", "DF003", "-f", "json")
    rules = {f["rule"] for f in json.loads(out)["targets"][0]["findings"]}
    assert rules == {"DF003"} and code == 0
    code, _, err = run(capsys, str(INSECURE), "--skip", "DF999")
    assert code == 2 and "unknown rule" in err


def test_build_arg(capsys, tmp_path):
    df = tmp_path / "Dockerfile"
    df.write_text("ARG TAG\nFROM node:${TAG}\nUSER 1\nHEALTHCHECK CMD true\n")
    _, out, _ = run(capsys, str(df), "--build-arg", "TAG=latest", "-f", "json")
    assert "DF003" in out


def test_config_file(capsys, tmp_path):
    (tmp_path / ".dockaudit.toml").write_text('skip = ["DF001"]\nfail-on = "low"\n[severity]\nDF005 = "critical"\n')
    df = tmp_path / "Dockerfile"
    df.write_text("FROM python:3.13-slim@sha256:" + "a" * 64 + "\n")
    code, out, _ = run(capsys, str(df), "-f", "json")
    findings = json.loads(out)["targets"][0]["findings"]
    assert [(f["rule"], f["severity"]) for f in findings] == [("DF005", "critical")]
    assert code == 1
    code, out, _ = run(capsys, str(df), "--no-config", "-f", "json")
    assert {f["rule"] for f in json.loads(out)["targets"][0]["findings"]} == {"DF001", "DF005"}


@pytest.mark.parametrize(
    "content,msg",
    [
        ('skip = ["NOPE1"]\n', "unknown rule"),
        ("colour = true\n", "unknown setting"),
        ('fail-on = "severe"\n', "unknown severity"),
        ("skip = [\n", ""),
        ("[image]\nmax-age = 3\n", "unknown setting"),
    ],
)
def test_bad_config(capsys, tmp_path, content, msg):
    cfg = tmp_path / "cfg.toml"
    cfg.write_text(content)
    code, _, err = run(capsys, str(INSECURE), "--config", str(cfg))
    assert code == 2 and msg in err


def test_sarif_output(capsys, tmp_path):
    sarif_path = tmp_path / "out.sarif"
    run(capsys, str(INSECURE), "--sarif-file", str(sarif_path), "-q")
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    run_ = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    rule_ids = [r["id"] for r in run_["tool"]["driver"]["rules"]]
    assert rule_ids == sorted(rule_ids)
    for res in run_["results"]:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"].endswith("examples/insecure/Dockerfile")
        assert loc["region"]["startLine"] >= 1
    assert all("security-severity" in r["properties"] for r in run_["tool"]["driver"]["rules"])


def test_markdown_output(capsys, tmp_path):
    out_file = tmp_path / "r.md"
    run(capsys, str(INSECURE), str(HARDENED), "-f", "markdown", "-o", str(out_file))
    md = out_file.read_text(encoding="utf-8")
    assert md.startswith("# dockaudit report")
    assert "✅ No findings." in md and "How to fix" in md and "DF016" in md


def test_github_mode(capsys, tmp_path, monkeypatch):
    summary, outputs = tmp_path / "summary.md", tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_OUTPUT", str(outputs))
    _, out, _ = run(capsys, str(INSECURE), "-q")
    assert "::error file=" in out and ",line=" in out
    assert "# dockaudit report" in summary.read_text(encoding="utf-8")
    values = dict(line.split("=", 1) for line in outputs.read_text(encoding="utf-8").split())
    assert int(values["critical"]) >= 3 and int(values["findings"]) > 10


def test_color_only_on_tty(capsys, monkeypatch):
    _, out, _ = run(capsys, str(INSECURE))
    assert "\033[" not in out


def test_rules_and_explain(capsys):
    code, out, _ = run(capsys, "rules")
    assert code == 0 and out.count("\n") == 28 and "IMG008" in out
    _, out, _ = run(capsys, "rules", "--kind", "image", "-f", "markdown")
    assert "| `IMG001` |" in out and "DF001" not in out
    code, out, _ = run(capsys, "explain", "img008")
    assert code == 0 and "docker save" in out and "Fix:" in out
    code, _, err = run(capsys, "explain", "XX1")
    assert code == 2


# images --------------------------------------------------------------------


def test_image_command_on_demo_archives(capsys, tmp_path):
    leaky = write_docker_archive(leaky_spec(), tmp_path / "leaky.tar", tag="acme/demo-api:latest")
    hardened = write_oci_layout(hardened_spec(), tmp_path / "hardened.tar")
    code, out, _ = run(capsys, "image", str(leaky), str(hardened), "-f", "json", "--max-age-days", "0")
    data = json.loads(out)
    leaky_rules = {f["rule"] for f in data["targets"][0]["findings"]}
    assert leaky_rules == {"IMG001", "IMG002", "IMG003", "IMG004", "IMG005", "IMG006", "IMG007", "IMG008", "IMG009"}
    assert data["targets"][1]["findings"] == []
    assert code == 1
    # Fake secrets never appear in full in any output format.
    for fmt in ("text", "json", "sarif", "markdown"):
        _, out, _ = run(capsys, "image", str(leaky), "-f", fmt)
        for line in out.splitlines():
            assert "BEGIN OPENSSH PRIVATE KEY-----\n" not in line
            assert "npm_" not in line or "****" in line


def test_image_no_layers(capsys, tmp_path):
    leaky = write_docker_archive(leaky_spec(), tmp_path / "leaky.tar")
    _, out, _ = run(capsys, "image", str(leaky), "--no-layers", "-f", "json")
    rules = {f["rule"] for f in json.loads(out)["targets"][0]["findings"]}
    assert not rules & {"IMG006", "IMG007", "IMG008"}


def test_image_errors_exit_2(capsys, tmp_path):
    bad = tmp_path / "bad.tar"
    bad.write_bytes(b"nope")
    code, out, err = run(capsys, "image", str(bad))
    assert code == 2 and "not a readable image archive" in err


def test_image_platform_option(capsys, tmp_path):
    from imagekit import ImageSpec, Step

    arm = ImageSpec(
        [Step("x", {"/a": "1"})], {"User": "1", "Healthcheck": {"Test": ["CMD", "true"]}}, architecture="arm64"
    )
    amd = ImageSpec([Step("x", {"/a": "1"})], {}, architecture="amd64")
    p = write_oci_layout([amd, arm], tmp_path / "multi.tar")
    code, out, _ = run(capsys, "image", str(p), "--platform", "linux/arm64", "-f", "json", "--max-age-days", "0")
    assert code == 0 and json.loads(out)["targets"][0]["summary"]["platform"] == "linux/arm64"
