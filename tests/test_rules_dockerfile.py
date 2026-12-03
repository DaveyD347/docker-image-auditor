import pytest

from conftest import SECURE_TAIL, ids, lint
from dockaudit.model import REGISTRY, Severity

PINNED = "FROM python:3.13-slim@sha256:" + "a" * 64


def clean(body: str = "", head: str = PINNED) -> str:
    return head + "\n" + body + "\n" + SECURE_TAIL


def test_secure_baseline_has_no_findings():
    assert ids(clean("RUN pip install flask")) == []


# DF001 / DF002 -------------------------------------------------------------


def test_df001_no_user():
    assert "DF001" in ids(PINNED + "\nHEALTHCHECK CMD true\n")


def test_df001_user_in_parent_stage_counts():
    text = PINNED + " AS base\nUSER 10001\nFROM base\nHEALTHCHECK CMD true\n"
    assert "DF001" not in ids(text)


def test_df001_user_only_in_builder_stage_does_not_count():
    text = PINNED + " AS build\nUSER 10001\nFROM nginx:1.27@sha256:" + "b" * 64 + "\nHEALTHCHECK CMD true\n"
    assert "DF001" in ids(text)


@pytest.mark.parametrize(
    "base",
    ["gcr.io/distroless/static-debian12:nonroot", "cgr.dev/chainguard/python:latest", "bitnami/redis:7.4"],
)
def test_df001_known_nonroot_bases(base):
    assert "DF001" not in ids(f"FROM {base}\nHEALTHCHECK CMD true\n")


def test_df001_chainguard_dev_variant_is_root():
    assert "DF001" in ids("FROM cgr.dev/chainguard/python:latest-dev\n")


@pytest.mark.parametrize("user", ["root", "0", "0:0", "root:root"])
def test_df002_last_user_root(user):
    found = lint(clean(f"USER {user}", head=PINNED).replace("USER 10001\n", ""))
    assert [f.rule_id for f in found] == ["DF002"]
    assert found[0].line == 2


def test_df002_switching_back_is_fine():
    assert ids(clean("USER root\nRUN apt-get update")) == []


def test_df002_variable_user_is_not_flagged():
    assert ids(PINNED + "\nUSER $APP_UID\nHEALTHCHECK CMD true\n") == []


# DF003 / DF004 -------------------------------------------------------------


@pytest.mark.parametrize("base", ["node", "node:latest", "docker.io/library/node:latest", "localhost:5000/app"])
def test_df003_latest(base):
    found = ids(clean(head=f"FROM {base}"))
    assert "DF003" in found and "DF004" not in found


def test_df003_not_for_stage_refs_scratch_or_unresolved():
    text = PINNED + " AS a\nFROM a\nFROM scratch\nARG X\nFROM ${X}\n" + SECURE_TAIL
    assert "DF003" not in ids(text)


def test_df003_resolves_arg_defaults():
    assert "DF003" in ids("ARG TAG=latest\nFROM node:${TAG}\n" + SECURE_TAIL)
    assert "DF003" not in ids("ARG TAG=22\nFROM node:${TAG}\n" + SECURE_TAIL)


def test_df004_tag_without_digest():
    found = lint(clean(head="FROM python:3.13-slim"))
    assert [f.rule_id for f in found] == ["DF004"]
    assert found[0].effective_severity == Severity.LOW


# DF005 ---------------------------------------------------------------------


def test_df005_missing_and_none():
    assert "DF005" in ids(PINNED + "\nUSER 1\n")
    found = lint(PINNED + "\nUSER 1\nHEALTHCHECK NONE\n")
    assert [f.rule_id for f in found] == ["DF005"] and "NONE" in found[0].message


def test_df005_inherited_from_parent_stage():
    assert ids(PINNED + " AS base\nHEALTHCHECK CMD true\nFROM base\nUSER 1\n") == []


# DF006 ---------------------------------------------------------------------


def test_df006_env_literal_secret():
    found = lint(clean("ENV DB_PASSWORD=hunter2hunter2"))
    assert [f.rule_id for f in found] == ["DF006"]
    assert "hunter2hunter2" not in (found[0].evidence or "")
    assert found[0].evidence.startswith("DB_PASSWORD=")


def test_df006_arg_without_default_is_medium():
    found = lint(clean("ARG NPM_TOKEN\nRUN npm ci"))
    assert found[0].rule_id == "DF006" and found[0].effective_severity == Severity.MEDIUM


def test_df006_env_copies_build_arg():
    found = lint(clean("ARG GITHUB_TOKEN\nENV GITHUB_TOKEN=$GITHUB_TOKEN"))
    sevs = sorted(f.effective_severity for f in found)
    assert sevs == [Severity.MEDIUM, Severity.HIGH]


def test_df006_legacy_env_form():
    assert ids(clean("ENV API_KEY abc123def456")) == ["DF006"]


@pytest.mark.parametrize(
    "env",
    [
        "ENV PASSWORD_FILE=/run/secrets/db",
        "ENV TOKEN_EXPIRY=3600",
        "ENV AUTH_ENABLED=true",
        "ENV DB_USER=app",
        "ENV SECRET_KEY=",
        "ENV KEYBOARD=us",
    ],
)
def test_df006_non_secret_names(env):
    assert ids(clean(env)) == []


def test_df006_only_shipped_stages():
    text = PINNED + " AS build\nARG NPM_TOKEN\nRUN npm ci\n" + clean(head="FROM nginx:1.27@sha256:" + "c" * 64)
    assert ids(text) == []


# DF007 ---------------------------------------------------------------------


@pytest.mark.parametrize("key", ["aws", "github", "npm", "slack", "stripe"])
def test_df007_known_formats(fake, key):
    found = lint(clean(f"RUN echo {fake[key]} > /tmp/x"))
    assert [f.rule_id for f in found] == ["DF007"]
    assert fake[key] not in found[0].evidence


def test_df007_password_in_url():
    found = lint(clean("RUN git clone https://deploy:Sup3rS3cret@git.example.com/app.git"))
    assert [f.rule_id for f in found] == ["DF007"]


def test_df007_in_heredoc_and_builder_stage(fake):
    text = (
        PINNED
        + f" AS build\nRUN <<EOF\nexport T={fake['github']}\nEOF\n"
        + clean(head="FROM nginx:1.27@sha256:" + "d" * 64)
    )
    found = lint(text)
    assert [f.rule_id for f in found] == ["DF007"] and found[0].line == 2


def test_df007_placeholders_are_ignored():
    assert ids(clean("RUN curl https://user:password@example.com/x -o /x")) == []
    assert ids(clean("RUN echo //r/:_authToken=${NPM_TOKEN} > .npmrc")) == []


# DF008 / DF016 -------------------------------------------------------------


@pytest.mark.parametrize(
    "src",
    [
        ".env",
        "id_rsa",
        "config/.env.production",
        ".aws/credentials",
        ".npmrc",
        "certs/server.key",
        ".git",
        "keystore.p12",
        "secrets/tls.pem",
    ],
)
def test_df008_sensitive_copy(src):
    assert ids(clean(f"COPY {src} /app/")) == ["DF008"]


@pytest.mark.parametrize("src", [".env.example", "id_rsa.pub", "src/", "package.json", "public.crt"])
def test_df008_not_sensitive(src):
    assert ids(clean(f"COPY {src} /app/")) == []


def test_df008_copy_from_builder_is_checked():
    assert ids(clean("COPY --from=build /root/.npmrc /root/.npmrc")) == ["DF008"]


def test_df008_builder_stage_copy_not_shipped():
    text = PINNED + " AS build\nCOPY .npmrc /root/\nRUN npm ci\n" + clean(head="FROM nginx:1.27@sha256:" + "e" * 64)
    assert ids(text) == []


def test_df016_deleted_later():
    found = lint(clean("COPY id_rsa /root/.ssh/id_rsa\nRUN git clone git@github.com:a/b.git && rm /root/.ssh/id_rsa"))
    assert [f.rule_id for f in found] == ["DF016"]
    assert found[0].line == 2 and "line 3" in found[0].message


def test_df016_rm_must_name_the_file():
    found = ids(clean("COPY .env /app/.env\nRUN rm -f /app/.envrc"))
    assert found == ["DF008"]


# DF009 / DF010 -------------------------------------------------------------


def test_df009_add_url():
    assert ids(clean("ADD https://example.com/tool.tar.gz /opt/")) == ["DF009"]
    assert ids(clean("ADD --checksum=sha256:" + "f" * 64 + " https://example.com/tool.tar.gz /opt/")) == []


def test_df009_git_sources_are_not_flagged():
    assert ids(clean("ADD git@github.com:moby/buildkit.git /src")) == []


def test_df010_add_local_file():
    assert ids(clean("ADD app.py /app/")) == ["DF010"]
    assert ids(clean("ADD rootfs.tar.gz /")) == []
    assert ids(clean("COPY app.py /app/")) == []


# DF011 ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "curl -fsSL https://get.example.com | sh",
        "wget -qO- https://x.io/install | sudo bash -s --",
        "curl https://x.io/i.sh | /bin/bash",
        'sh -c "$(curl -fsSL https://x.io/install.sh)"',
        "bash <(curl -s https://x.io/i.sh)",
        "curl -s https://bootstrap.pypa.io/get-pip.py | python3",
    ],
)
def test_df011_pipe_to_shell(cmd):
    assert "DF011" in ids(clean(f"RUN {cmd}"))


def test_df011_download_then_verify_is_fine():
    assert ids(clean("RUN curl -fsSLo i.sh https://x.io/i.sh && echo 'abc  i.sh' | sha256sum -c && sh i.sh")) == []


# DF012 ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "RUN curl -k https://x.io/a -o a",
        "RUN curl -fsSLk https://x.io/a -o a",
        "RUN curl --insecure https://x.io/a",
        "RUN wget --no-check-certificate https://x.io/a",
        "RUN pip install --trusted-host pypi.internal flask",
        "RUN npm config set strict-ssl false",
        "RUN git config --global http.sslVerify false",
        "RUN apt-get install -y --allow-unauthenticated foo",
        "RUN apk add --allow-untrusted /tmp/x.apk",
        "RUN dnf install -y --nogpgcheck foo",
        "RUN rpm -i --nosignature foo.rpm",
        "ENV NODE_TLS_REJECT_UNAUTHORIZED=0",
        "ENV PYTHONHTTPSVERIFY=0",
        "ENV GIT_SSL_NO_VERIFY=true",
    ],
)
def test_df012_verification_disabled(line):
    assert ids(clean(line)) == ["DF012"]


@pytest.mark.parametrize(
    "line",
    [
        "RUN curl -fsSL https://x.io -o key.asc",
        "RUN curl --key client.key https://x",
        "ENV NODE_TLS_REJECT_UNAUTHORIZED=1",
    ],
)
def test_df012_negatives(line):
    assert ids(clean(line)) == []


# DF013 ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd", ["chmod 777 /app", "chmod -R 0777 /data", "chmod o+w /etc/x", "chmod a+rwx /x", "chmod 1777 /scratch"]
)
def test_df013_world_writable(cmd):
    assert ids(clean(f"RUN {cmd}")) == ["DF013"]


@pytest.mark.parametrize("cmd", ["chmod 755 /app", "chmod +x run.sh", "chmod u+w file", "chmod 0644 f"])
def test_df013_negatives(cmd):
    assert ids(clean(f"RUN {cmd}")) == []


def test_df013_copy_chmod_flag():
    assert ids(clean("COPY --chmod=777 run.sh /app/")) == ["DF013"]
    assert ids(clean("COPY --chmod=755 run.sh /app/")) == []


# DF014 / DF015 -------------------------------------------------------------


def test_df014_ssh():
    assert ids(clean("EXPOSE 8080 22/tcp")) == ["DF014"]
    assert ids(clean("RUN apt-get install -y openssh-server")) == ["DF014"]
    assert ids(clean("EXPOSE 2222 8022")) == []


def test_df015_sudo():
    assert ids(clean("RUN apt-get install -y sudo")) == ["DF015"]
    assert ids(clean("RUN echo pseudo-terminal && apt-get install sudo-ldap-free")) == []


# DF017 ---------------------------------------------------------------------


def test_df017_dockerignore(tmp_path):
    text = clean("COPY . /app")
    assert ids(text, context_dir=tmp_path) == ["DF017"]
    (tmp_path / ".dockerignore").write_text(".git\n")
    assert ids(text, context_dir=tmp_path) == []


def test_df017_per_dockerfile_ignore_file(tmp_path):
    (tmp_path / "Dockerfile.dockerignore").write_text(".git\n")
    assert ids(clean("COPY . ."), context_dir=tmp_path) == []


def test_df017_needs_a_context():
    assert ids(clean("COPY . /app")) == []


def test_df017_specific_paths_are_fine(tmp_path):
    assert ids(clean("COPY src/ /app/src/"), context_dir=tmp_path) == []


# DF018 ---------------------------------------------------------------------


def test_df018_extra_index_url():
    assert ids(clean("RUN pip install --extra-index-url https://pypi.internal/simple acme-lib")) == ["DF018"]
    assert ids(clean("RUN pip install --require-hashes --extra-index-url https://p/simple -r req.txt")) == []


# suppression & options -----------------------------------------------------


def test_inline_ignore():
    assert ids("# dockaudit:ignore DF003\nFROM node\n" + SECURE_TAIL) == []


def test_inline_ignore_all():
    assert ids(clean("# dockaudit:ignore=all\nRUN chmod 777 /x")) == []


def test_file_ignore():
    assert ids("# dockaudit:ignore-file DF001, DF005\n" + PINNED + "\n") == []


def test_options_skip_only_and_severity():
    text = "FROM node\n"
    assert set(ids(text)) == {"DF001", "DF003", "DF005"}
    assert set(ids(text, skip={"DF001"})) == {"DF003", "DF005"}
    assert ids(text, only={"DF003"}) == ["DF003"]
    found = lint(text, only={"DF005"}, severity={"DF005": Severity.HIGH})
    assert found[0].effective_severity == Severity.HIGH


def test_findings_sorted_by_severity():
    sevs = [f.effective_severity for f in lint("FROM node\nRUN chmod 777 /x\n")]
    assert sevs == sorted(sevs, reverse=True)


def test_every_dockerfile_rule_has_metadata():
    rules = [r for r in REGISTRY.rules.values() if r.kind == "dockerfile"]
    assert len(rules) == 18
    for r in rules:
        assert r.description and r.fix and r.title
