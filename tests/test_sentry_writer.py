import hashlib
import json
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
PATH = "/api/0/projects/example/selected/issues/"
SHORT_ID = "SELECTED-4"
ISSUE_ID = "123456789012"


def request(stream):
    line = stream.readline(8192).decode().strip()
    headers = {}
    for _ in range(32):
        header = stream.readline(8192)
        if header == b"\r\n":
            body = stream.read(int(headers.get("content-length", "0")))
            return line, headers, json.loads(body) if body else None
        if not header:
            break
        name, _, value = header.decode().partition(":")
        headers[name.lower()] = value.strip()
    raise ValueError("Invalid synthetic request")


@unittest.skipUnless(sys.platform == "darwin" and NODE, "Requires macOS sandbox and Node")
class SentryWriterTests(unittest.TestCase):
    def test_bundled_writer_uses_one_reviewed_issue_and_fails_closed(self):
        node = str(Path(NODE).resolve())
        if "--use-env-proxy" not in subprocess.check_output([node, "--help"], text=True):
            self.skipTest("Node must implement --use-env-proxy")
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        home, release = base / "home", base / "release"
        repo = home / "repo"
        repo.mkdir(parents=True)
        subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/build.py"), str(release)],
            check=True, capture_output=True, timeout=15,
        )
        key, ca, config = base / "key.pem", base / "ca.pem", base / "openssl.conf"
        config.write_text(
            "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
            "[dn]\nCN=sentry.io\n[ext]\nsubjectAltName=DNS:sentry.io\n"
        )
        subprocess.run([
            "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-config", str(config), "-out", str(ca), "-keyout", str(key),
        ], check=True, capture_output=True, timeout=10)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(ca, key)
        certificate = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).digest()
        fingerprint = "SHA256:" + ":".join(f"{byte:02X}" for byte in certificate)
        records = []
        issue = {
            "id": ISSUE_ID, "shortId": SHORT_ID, "project": {"slug": "selected"},
            "status": "unresolved", "title": "fixture-private",
        }
        cases = {"lookup": [issue], "direct": True, "brokered": True, "put_status": 200}

        class Proxy(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(4)
                with self.request.makefile("rb") as stream:
                    connect, connect_headers, _ = request(stream)
                self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                with tls.wrap_socket(self.request, server_side=True) as connection:
                    with connection.makefile("rb") as stream:
                        line, headers, body = request(stream)
                    method, target, _ = line.split()
                    records.append((connect, connect_headers, method, target, headers, body))
                    lookup = "shortIdLookup=1" in target
                    status = cases["put_status"] if method == "PUT" else 200
                    data = cases["lookup"] if lookup else []
                    if method == "PUT":
                        data = body
                        if actor := body.get("assignedTo"):
                            kind, identifier = actor.split(":")
                            data = {"assignedTo": {"type": kind, "id": identifier}}
                    payload = json.dumps(data).encode() if status != 204 else b""
                    response = (
                        f"HTTP/1.1 {status} Fixture\r\nContent-Length: {len(payload)}\r\n"
                        "Content-Type: application/json\r\nConnection: close\r\n"
                    )
                    if cases["brokered"]:
                        response += "X-Agent-Vault-Decision: brokered\r\n"
                    if lookup and cases["direct"]:
                        response += "X-Sentry-Direct-Hit: 1\r\n"
                    connection.sendall(response.encode() + b"\r\n" + payload)

        server = self.enterContext(socketserver.TCPServer(("127.0.0.1", 0), Proxy))
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)
        proxy = f"127.0.0.1:{server.server_address[1]}"
        provider = base / "infisical"
        provider.write_text(f"#!{sys.executable} -I\n" + """
import os, subprocess, sys
args = sys.argv[1:]
assert args[:2] == ['agent-vault', 'run']
assert '--access-bundle=example-sentry-write' in args
assert '--no-mcp-servers' in args
port = next(arg.split('=', 1)[1] for arg in args if arg.startswith('--proxy='))
endpoint = 'http://fixture:session@' + port
env = dict(os.environ, HTTP_PROXY=endpoint, HTTPS_PROXY=endpoint)
raise SystemExit(subprocess.run(args[args.index('--')+1:], env=env).returncode)
""")
        provider.chmod(0o700)
        runtime = base / "runtime.json"
        runtime.write_text(json.dumps({
            "infisical": str(provider), "ca-file": str(ca),
            "ca-fingerprint": fingerprint, "node": node,
        }))
        runtime.chmod(0o600)
        state = home / ".config/runbox"
        state.mkdir(mode=0o700, parents=True)
        settings = state / "sentry-reader.json"
        settings.write_text(json.dumps({
            "vault_instance": "https://app.infisical.com",
            "vault_project": "11111111-1111-4111-8111-111111111111",
            "vault_proxy": proxy, "source_environment": "dev", "source_path": "/",
            "sentry_org": "example",
        }))
        settings.chmod(0o600)
        (repo / ".runbox.yaml").write_text(json.dumps({
            "version": 1, "default": "writer", "profiles": {
                "writer": {"uses": "sentry-writer@1", "with": {
                    "sentry_project": "selected", "vault_bundle": "example-sentry-write",
                }},
            },
        }))
        command = [sys.executable, "-I", "-B", str(release / "runbox.pyz"), "--repo", str(repo)]

        def run(*arguments, success=True):
            result = subprocess.run(
                command + list(arguments), env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
                cwd=repo, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
            self.assertNotIn("fixture-private", result.stdout + result.stderr)
            return result

        run("approve", "--runtime", str(runtime))
        run("check")
        self.assertIn("explicit --profile", run(
            "run", "--", "sentry-issue-write", SHORT_ID, "status", "resolved", success=False,
        ).stderr)
        writer = ("--profile", "writer", "run", "--", "sentry-issue-write")
        run(*writer, SHORT_ID, "status", "resolved", "EXTRA-1", success=False)
        self.assertEqual(records, [])
        self.assertTrue(json.loads(run("check", "--online").stdout)["read_only"])
        self.assertEqual([(r[2], r[3]) for r in records], [("GET", PATH + "?limit=1&statsPeriod=")])

        for action, value, body in (
            ("status", "resolved", {"status": "resolved"}),
            ("assign", "team:42", {"assignedTo": "team:42"}),
        ):
            self.assertTrue(json.loads(run(*writer, SHORT_ID, action, value).stdout)["changed"])
            lookup, write = records[-2:]
            self.assertEqual(lookup[2], "GET")
            self.assertEqual(parse_qs(urlsplit(lookup[3]).query)["query"], [SHORT_ID])
            self.assertEqual(write[2:4], ("PUT", PATH + "?id=" + ISSUE_ID))
            self.assertEqual(write[5], body)

        for name, value in (
            ("lookup", [{**issue, "project": {"slug": "foreign"}}]),
            ("lookup", [{**issue, "id": ""}]),
            ("lookup", [issue, issue]),
            ("direct", False),
            ("brokered", False),
        ):
            with self.subTest(case=name, value=value):
                count, original = len(records), cases[name]
                cases[name] = value
                run(*writer, SHORT_ID, "status", "resolved", success=False)
                cases[name] = original
                self.assertEqual([r[2] for r in records[count:]], ["GET"])

        cases["put_status"] = 204
        count = len(records)
        result = run(*writer, SHORT_ID, "status", "ignored", success=False)
        self.assertIn("did not confirm the update", result.stderr)
        self.assertEqual([r[2] for r in records[count:]], ["GET", "PUT"])
        for connect, proxy_headers, _, _, headers, _ in records:
            self.assertEqual(connect, "CONNECT sentry.io:443 HTTP/1.1")
            self.assertIn("proxy-authorization", proxy_headers)
            self.assertNotIn("proxy-authorization", headers)
            self.assertEqual(headers["authorization"], "Bearer sentry_write_public_placeholder")
