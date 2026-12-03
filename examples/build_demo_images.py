"""Build two small demo images to try `dockaudit image` on, without Docker.

    python examples/build_demo_images.py            # writes build/demo-*.tar
    dockaudit image build/demo-leaky.tar

`demo-leaky.tar` mimics a Node.js app built from examples/insecure/Dockerfile:
it runs as root, has no health check, bakes a token into its environment and
build history, ships a `.env` and `.git`, and contains an SSH key that a later
layer "deleted". `demo-hardened.tar` is the same app built the right way.

The fake credentials are generated at run time (seeded, so the output is
stable) rather than committed, so this repository never contains anything that
looks like a real secret.
"""

from __future__ import annotations

import base64
import random
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from imagekit import ImageSpec, Step, write_docker_archive, write_oci_layout  # noqa: E402

BASE_FILES = {
    "/etc/os-release": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n',
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnode:x:1000:1000::/home/node:/bin/bash\n",
    "/usr/local/bin/node": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64,
    "/usr/share/doc/openssl/README": "-----BEGIN RSA PRIVATE KEY----- (documentation sample, ignored)\n",
}
APP_FILES = {
    "/app/package.json": '{"name": "demo-api", "version": "1.4.2", "main": "server.js"}\n',
    "/app/server.js": "require('http').createServer((q, s) => s.end('ok')).listen(3000);\n",
    "/app/src/healthcheck.js": "process.exit(0);\n",
}


def fake_secrets(seed: int = 347) -> dict[str, str]:
    rnd = random.Random(seed)

    def rand(alphabet: str, n: int) -> str:
        return "".join(rnd.choice(alphabet) for _ in range(n))

    key_body = base64.encodebytes(bytes(rnd.getrandbits(8) for _ in range(400))).decode()
    return {
        "aws_id": "AKIA" + rand(string.ascii_uppercase + string.digits, 16),
        "aws_secret": rand(string.ascii_letters + string.digits + "/+", 40),
        "npm": "npm_" + rand(string.ascii_letters + string.digits, 36),
        "gh": "gh" + "p_" + rand(string.ascii_letters + string.digits, 36),
        "ssh_key": "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + key_body + "-----END OPENSSH PRIVATE KEY-----\n",
        "db_password": rand(string.ascii_letters + string.digits, 18),
    }


def leaky_spec() -> ImageSpec:
    s = fake_secrets()
    return ImageSpec(
        steps=[
            Step("/bin/sh -c #(nop) ADD file:4b03b5f551e3fb0b in / ", BASE_FILES),
            Step('/bin/sh -c #(nop)  CMD ["bash"]'),
            Step("ARG NPM_TOKEN"),
            Step(f"ENV DATABASE_URL=postgres://app:{s['db_password']}@db.internal:5432/app"),
            Step("WORKDIR /app"),
            Step(
                "COPY . . # buildkit",
                {
                    **APP_FILES,
                    "/app/.env": f"DATABASE_URL=postgres://app:{s['db_password']}@db.internal:5432/app\n"
                    f"GITHUB_TOKEN={s['gh']}\n",
                    "/app/.git/config": '[remote "origin"]\n\turl = git@github.com:acme/demo-api.git\n',
                },
            ),
            Step("COPY id_rsa /root/.ssh/id_rsa # buildkit", {"/root/.ssh/id_rsa": s["ssh_key"]}),
            Step(
                f'RUN |1 NPM_TOKEN={s["npm"]} /bin/sh -c echo "//registry.npmjs.org/:_authToken=${{NPM_TOKEN}}" '
                "> .npmrc && npm ci && rm /root/.ssh/id_rsa # buildkit",
                {
                    "/app/.npmrc": f"//registry.npmjs.org/:_authToken={s['npm']}\n",
                    "/app/node_modules/left-pad/index.js": "module.exports = (s) => s;\n",
                    "/root/.ssh/id_rsa": None,
                },
            ),
            Step(
                "RUN /bin/sh -c mkdir -p /root/.aws && printf ... > /root/.aws/credentials # buildkit",
                {
                    "/root/.aws/credentials": f"[default]\naws_access_key_id = {s['aws_id']}\n"
                    f"aws_secret_access_key = {s['aws_secret']}\n",
                },
            ),
            Step("EXPOSE map[22/tcp:{} 3000/tcp:{}]"),
            Step('CMD ["node" "server.js"]'),
        ],
        config={
            "Env": [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "NODE_VERSION=22.11.0",
                f"DATABASE_URL=postgres://app:{s['db_password']}@db.internal:5432/app",
                f"API_SECRET={s['db_password'][::-1]}",
            ],
            "Cmd": ["node", "server.js"],
            "WorkingDir": "/app",
            "ExposedPorts": {"22/tcp": {}, "3000/tcp": {}},
        },
        created="2025-03-02T09:14:00Z",
    )


def hardened_spec() -> ImageSpec:
    return ImageSpec(
        steps=[
            Step(
                "bazel build @nodejs22_debian12//:nonroot",
                {**BASE_FILES, "/etc/passwd": "nonroot:x:65532:65532::/home/nonroot:/sbin/nologin\n"},
            ),
            Step("WORKDIR /app"),
            Step("COPY /src /app # buildkit", APP_FILES),
            Step("USER 65532:65532"),
            Step("EXPOSE map[3000/tcp:{}]"),
            Step('HEALTHCHECK &{["CMD" "/nodejs/bin/node" "/app/src/healthcheck.js"] "30s" "3s" "10s" "0s" \'\\x00\'}'),
            Step('CMD ["src/server.js"]'),
        ],
        config={
            "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "NODE_ENV=production"],
            "User": "65532:65532",
            "Cmd": ["src/server.js"],
            "WorkingDir": "/app",
            "ExposedPorts": {"3000/tcp": {}},
            "Healthcheck": {"Test": ["CMD", "/nodejs/bin/node", "/app/src/healthcheck.js"], "Interval": 30000000000},
        },
        created="2026-11-30T12:00:00Z",
    )


def main(out_dir: str = "build") -> None:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    leaky = write_docker_archive(leaky_spec(), out / "demo-leaky.tar", tag="acme/demo-api:latest")
    hardened = write_oci_layout(hardened_spec(), out / "demo-hardened.tar", ref_name="1.4.2")
    print(f"wrote {leaky} (docker save format)")
    print(f"wrote {hardened} (OCI layout)")


if __name__ == "__main__":
    main(*sys.argv[1:2])
