"""Build an isolated approved desktop MCP profile with a synthetic native CLI."""

import hashlib
import json
import ssl
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DesktopMcp:
    def __init__(self, base, name, address, endpoint, ca, environment, imports=()):
        base = base.resolve()
        ca = ca.resolve()
        home, release = base / "home", base / "release"
        repo = home / name
        repo.mkdir(parents=True)
        subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/build.py"), str(release)],
            check=True,
            capture_output=True,
            timeout=10,
        )
        self.expired = base / "expired"
        self.events = base / "native-events"
        native = base / "infisical"
        native.write_text(
            f"#!{sys.executable} -I\n"
            + f"events, expired = {str(self.events)!r}, {str(self.expired)!r}\n"
            + """
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import os
import sys
import uuid

args = sys.argv[1:]
event = " ".join(args[:3] if args[1] == "sessions" else args[:2])
with open(events, "a") as stream:
    stream.write(event + "\\n")
if args[:3] == ["agent-vault", "sessions", "create"]:
    assert not os.isatty(1) and not os.read(0, 1)
    if Path(expired).exists():
        print("your Infisical login has expired or is missing", file=sys.stderr)
        print("fixture-private-diagnostic", file=sys.stderr)
        sys.exit(1)
    assert "--access-bundle=example-read" in args
    print(json.dumps({
        "id": str(uuid.uuid4()),
        "token": "agv_synthetic",
        "expiresAt": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
    }))
elif args[:3] == ["agent-vault", "sessions", "revoke"]:
    assert args[3].startswith("--domain=")
    assert os.environ["INFISICAL_AGENT_VAULT_SESSION_TOKEN"] == "agv_synthetic"
elif args[:2] == ["agent-vault", "run"]:
    assert not any(a.startswith("--access-bundle=") for a in args)
    assert os.environ["INFISICAL_AGENT_VAULT_SESSION_TOKEN"] == "agv_synthetic"
    proxy = next(a.split("=", 1)[1] for a in args if a.startswith("--proxy="))
    capability = os.environ.pop("INFISICAL_AGENT_VAULT_SESSION_TOKEN")
    os.environ["HTTP_PROXY"] = os.environ["HTTPS_PROXY"] = "http://fixture:" + capability + "@" + proxy
    child = args[args.index("--") + 1:]
    os.execv(child[0], child)
else:
    sys.exit(9)
"""
        )
        native.chmod(0o700)
        python = Path(sys.executable).absolute()
        python_root = Path(sys.base_prefix).resolve()
        fingerprint = "SHA256:" + ":".join(
            f"{byte:02X}"
            for byte in hashlib.sha256(
                ssl.PEM_cert_to_DER_cert(ca.read_text())
            ).digest()
        )
        runtime = {
            "infisical": str(native),
            "ca-file": str(ca),
            "ca-fingerprint": fingerprint,
            "python": str(python),
            "python-root": str(python_root),
            "imports": list(imports),
        }
        if python == Path(sys.prefix) / "bin/python" and sys.prefix != sys.base_prefix:
            runtime["venv"] = sys.prefix
        runtime_file = base / "runtime.json"
        runtime_file.write_text(json.dumps(runtime))
        runtime_file.chmod(0o600)
        argv = [
            "{python}",
            "-I",
            "-S",
            "-B",
            "{release}/resources/mcp-proxy.py",
            name + ".json",
        ]
        permissions = {
            "read": [
                {"directory": "{python-root}"},
                *([{"directory": "{venv}"}] if "venv" in runtime else []),
                *({"directory": location} for location in imports),
                {"file": "{release}/resources/mcp-proxy.py"},
                {"file": "{release}/resources/" + name + ".json"},
                {"file": "{ca-file}"},
            ],
            "write": [],
            "execute": ["{python}", "{python-real}"],
        }
        profile = {
            "provider": {
                "type": "infisical",
                "instance": "https://example.invalid",
                "project-id": "11111111-1111-4111-8111-111111111111",
                "access-bundle": "example-read",
            },
            "session": {"ttl": "30m", "proxy": address},
            "environment": {"MCP_ENDPOINT": endpoint, **environment},
            "execution": {
                "sandbox": "macos-command",
                "command": name,
                "argv": argv,
                "probe-argv": [*argv, "check"],
                "arguments": [["serve"], ["check"], ["list"], ["call"]],
                "integrity": {"files": []},
                "permissions": permissions,
            },
        }
        (repo / ".runbox.yaml").write_text(
            json.dumps(
                {
                    "version": 1,
                    "default": "mcp",
                    "profiles": {"mcp": profile},
                }
            )
        )
        self.env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
        self.command = [
            sys.executable,
            "-I",
            "-B",
            str(release / "runbox.pyz"),
            "--repo",
            str(repo),
        ]
        subprocess.run(
            [*self.command, "approve", "--runtime", str(runtime_file)],
            env=self.env,
            check=True,
            capture_output=True,
            timeout=10,
        )
        self.arguments = [*self.command[1:], "run", "--", name]

    def native_events(self):
        return self.events.read_text().splitlines() if self.events.exists() else []
