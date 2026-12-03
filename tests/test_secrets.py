import pytest

from conftest import FAKE
from dockaudit.secrets import (
    article,
    find_secrets,
    is_secret_name,
    redact,
    scrub,
    sensitive_copy_source,
    sensitive_file_kind,
)


@pytest.mark.parametrize(
    "key,kind",
    [
        ("aws", "AWS access key ID"),
        ("github", "GitHub token"),
        ("npm", "npm token"),
        ("slack", "Slack token"),
        ("stripe", "Stripe live key"),
        ("pem", "private key"),
    ],
)
def test_known_formats(key, kind):
    assert [m.kind for m in find_secrets(f"value: {FAKE[key]}\n")] == [kind]


def test_aws_secret_access_key_assignment():
    found = find_secrets(f"aws_secret_access_key = {FAKE['aws_secret']}\n")
    assert found[0].kind == "AWS secret access key" and found[0].value == FAKE["aws_secret"]


def test_private_key_header_alone_is_documentation():
    assert find_secrets("Paste your -----BEGIN PRIVATE KEY----- block here") == []


def test_encrypted_pem_with_headers():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB\n\n" + "Q" * 64
    assert find_secrets(pem)[0].kind == "private key"


def test_password_in_url_and_placeholders():
    assert find_secrets("postgres://app:pa55word99@db:5432/x")[0].value == "pa55word99"
    assert find_secrets("https://user:password@host/") == []
    assert find_secrets("https://user:${PASS}@host/") == []


def test_npmrc_token_requires_real_looking_value():
    assert find_secrets("//r/:_authToken=MYTOKEN") == []
    assert find_secrets("//r/:_authToken=${NPM_TOKEN}") == []
    token = "0f1e2d3c-" + "4b5a-6978-8796-" + "a5b4c3d2e1f0"  # assembled so push protection stays quiet
    assert find_secrets("//r/:_authToken=" + token)[0].kind == "npm auth token"


def test_docker_config_auth():
    assert find_secrets('{"auths": {"r.io": {"auth": "ZGV2OnMzY3JldHBhc3M="}}}')[0].kind == "Docker registry auth"


def test_dedup_and_limit():
    text = (FAKE["aws"] + " ") * 5
    assert len(find_secrets(text)) == 1
    many = " ".join("AKIA" + str(i).zfill(16) for i in range(30))
    assert len(find_secrets(many, limit=4)) == 4


def test_redact():
    assert redact(FAKE["aws"]).startswith("AKIA") and redact(FAKE["aws"]).count("*") == 12
    assert redact("short") == "*****"
    assert redact("abcdefghij") == "ab******ij"
    assert redact(FAKE["pem"]) == "-----BEGIN RSA PRIVATE KEY-----"


def test_scrub_redacts_secrets_and_build_args():
    out = scrub(f"RUN |2 NPM_TOKEN=abcdef123456 FOO=bar /bin/sh -c echo {FAKE['github']}")
    assert "abcdef123456" not in out and FAKE["github"] not in out
    assert "FOO=bar" in out


@pytest.mark.parametrize(
    "name",
    [
        "DB_PASSWORD",
        "MYSQL_ROOT_PASSWORD",
        "API_KEY",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "SECRET",
        "npm-token",
        "CLIENT_SECRET",
        "PRIVATE_KEY",
        "SENTRY_DSN",
        "REDIS_PASSWD",
    ],
)
def test_secret_names(name):
    assert is_secret_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "PASSWORD_FILE",
        "TOKEN_EXPIRY",
        "PATH",
        "KEYBOARD",
        "AWS_ACCESS_KEY_ID",
        "AUTH_ENABLED",
        "DB_USER",
        "PASSWORD_LENGTH",
        "SECRETARY",
        "GPG_KEY",
        "TOKENIZER",
    ],
)
def test_non_secret_names(name):
    assert not is_secret_name(name)


@pytest.mark.parametrize(
    "path,content,kind",
    [
        ("/root/.ssh/id_rsa", None, "SSH private key"),
        ("/etc/ssh/ssh_host_ed25519_key", None, "SSH host private key"),
        ("/app/.env", None, "dotenv file"),
        ("/app/.env.production", None, "dotenv file"),
        ("/root/.aws/credentials", None, "AWS credentials file"),
        ("/app/.git/config", None, "git repository metadata"),
        ("/home/a/.npmrc", b"//r/:_authToken=x", "npm config file"),
        ("/etc/tls/server.key", b"-----BEGIN PRIVATE KEY-----", "private key file"),
        ("/root/.docker/config.json", b'{"auths":{"x":{"auth":"abc"}}}', "Docker registry credentials"),
    ],
)
def test_sensitive_files(path, content, kind):
    assert sensitive_file_kind(path, content if content is not None else b"") == kind


@pytest.mark.parametrize(
    "path,content",
    [
        ("/app/.env.example", None),
        ("/root/.ssh/id_rsa.pub", None),
        ("/home/a/.npmrc", b"registry=https://r.example/"),
        ("/etc/ssl/certs/ca.pem", b"-----BEGIN CERTIFICATE-----"),
        ("/usr/lib/x/env.py", None),
    ],
)
def test_not_sensitive_files(path, content):
    assert sensitive_file_kind(path, content if content is not None else b"") is None


def test_content_check_needs_content():
    assert sensitive_file_kind("/home/a/.npmrc", None) is None


@pytest.mark.parametrize(
    "src", [".ssh/", "./.aws", "deploy/id_ed25519", "ci/.netrc", ".git-credentials", "prod.tfvars"]
)
def test_sensitive_copy_sources(src):
    assert sensitive_copy_source(src)


@pytest.mark.parametrize("src", [".", "./", "src", "app.py", ".env.sample", "keys/id_rsa.pub", ".gitignore"])
def test_copy_sources_ok(src):
    assert sensitive_copy_source(src) is None


def test_article():
    assert article("AWS key") == "an AWS key"
    assert article("npm token") == "an npm token"
    assert article("GitHub token") == "a GitHub token"
