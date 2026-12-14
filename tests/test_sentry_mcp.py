"""Exercise the actual Sentry stdio bridge across synthetic authenticated TLS."""

import base64
import copy
from http.server import BaseHTTPRequestHandler
import json
from pathlib import Path
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

from tests.mcp_support import DesktopMcp


BRIDGE = Path(__file__).resolve().parents[1] / "runbox/resources/mcp-proxy.py"
HOST = "sentry.example.test"
ENDPOINT = f"https://{HOST}/mcp"
PLACEHOLDER = "sentry_mcp_public_placeholder"


class SentryHTTPFixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = message["method"]
        self.server.requests.append(
            (
                message,
                self.path,
                self.headers["Authorization"],
                self.headers.get("Mcp-Session-Id"),
                self.headers["MCP-Protocol-Version"],
            )
        )
        session = None
        if method == "initialize":
            self.server.sessions += 1
            session = f"synthetic-{self.server.sessions}"
            result = {"protocolVersion": "2025-03-26"}
        elif method == "notifications/initialized":
            self.send_response(202)
            self.end_headers()
            return
        elif method == "tools/list":
            result = {"tools": self.server.catalog}
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": "synthetic response"}]}
        else:
            self.send_error(405)
            return
        response = json.dumps(
            {"jsonrpc": "2.0", "id": message["id"], "result": result}
        ).encode()
        self.send_response(200)
        if session:
            self.send_header("Mcp-Session-Id", session)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


class SentryConnectFixture(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        with self.request.makefile("rb") as request:
            if not request.readline().startswith(f"CONNECT {HOST}:443 ".encode()):
                return
            headers = []
            for header in request:
                if header == b"\r\n":
                    break
                headers.append(header.lower())
        if not any(h.startswith(b"proxy-authorization: basic ") for h in headers):
            return
        self.server.tunnels += 1
        self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        with self.server.context.wrap_socket(self.request, server_side=True) as tls:
            SentryHTTPFixture(tls, self.client_address, self.server)


class SentryBridgeTests(unittest.TestCase):
    def test_local_discovery_and_guarded_on_demand_calls(self):
        with tempfile.TemporaryDirectory(prefix="runbox-sentry-test-") as temporary:
            cert = Path(temporary) / "fixture.pem"
            key = Path(temporary) / "fixture.key"
            subprocess.run(
                [
                    "/usr/bin/openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    f"/CN={HOST}",
                    "-addext",
                    f"subjectAltName=DNS:{HOST}",
                    "-out",
                    str(cert),
                    "-keyout",
                    str(key),
                ],
                capture_output=True,
                check=True,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            with socketserver.ThreadingTCPServer(
                ("127.0.0.1", 0), SentryConnectFixture
            ) as proxy:
                proxy.daemon_threads = True
                proxy.context = context
                proxy.requests, proxy.sessions, proxy.tunnels = [], 0, 0
                worker = threading.Thread(target=proxy.serve_forever, daemon=True)
                worker.start()
                try:
                    address = f"127.0.0.1:{proxy.server_address[1]}"
                    policy = {
                        "profile": {
                            "environment": {"MCP_ENDPOINT": ENDPOINT},
                            "session": {"proxy": address},
                        },
                        "runtime": {"ca-file": str(cert)},
                    }
                    proxy_url = f"http://fixture:synthetic@{address}"
                    environment = {
                        "RUNBOX_POLICY": base64.urlsafe_b64encode(
                            json.dumps(policy).encode()
                        ).decode(),
                        "HTTP_PROXY": proxy_url,
                        "HTTPS_PROXY": proxy_url,
                        "MCP_ENDPOINT": ENDPOINT,
                        "SENTRY_MCP_CA": str(cert),
                        "SENTRY_MCP_AUTH": PLACEHOLDER,
                    }

                    def run_bridge(mode, messages=()):
                        result = subprocess.run(
                            [
                                sys.executable,
                                "-I",
                                "-S",
                                "-B",
                                str(BRIDGE),
                                "sentry-mcp.json",
                                mode,
                            ],
                            env=environment,
                            input="".join(json.dumps(m) + "\n" for m in messages),
                            text=True,
                            capture_output=True,
                            timeout=12,
                            check=True,
                        )
                        return [json.loads(line) for line in result.stdout.splitlines()]

                    def request(method, request_id=None, params=None):
                        message = {"jsonrpc": "2.0", "method": method}
                        if request_id is not None:
                            message["id"] = request_id
                        if params is not None:
                            message["params"] = params
                        return message

                    catalog = run_bridge("list")[0]["result"]["tools"]
                    self.assertEqual(len(catalog), 17)
                    update = next(
                        tool for tool in catalog if tool["name"] == "update_issue"
                    )
                    update_fields = update["inputSchema"]["properties"]
                    self.assertNotIn("assignedTo", update_fields)
                    self.assertEqual(
                        update_fields["status"]["enum"],
                        ["resolved", "unresolved", "ignored"],
                    )
                    live_catalog = copy.deepcopy(catalog)
                    live_traces = next(
                        tool for tool in live_catalog if tool["name"] == "search_traces"
                    )
                    trace_fields = live_traces["inputSchema"]["properties"]
                    self.assertNotIn("timeSeries", trace_fields)
                    trace_fields["timeSeries"] = {"type": "object"}
                    live_errors = next(
                        tool for tool in live_catalog if tool["name"] == "search_errors"
                    )
                    error_fields = live_errors["inputSchema"]["properties"]
                    self.assertNotIn("timeSeries", error_fields)
                    error_fields["timeSeries"] = {"type": "object"}
                    proxy.catalog = live_catalog
                    discovery = [
                        request("initialize", 0, {"protocolVersion": "2025-11-25"}),
                        request("notifications/initialized"),
                        request("ping", 1),
                        request("tools/list", 2),
                        request("notifications/cancelled", params={"requestId": 2}),
                    ]
                    invalid = [
                        request("tools/call", 3, {"name": "create_issue"}),
                        request(
                            "tools/call",
                            4,
                            {
                                "name": "whoami",
                                "arguments": {
                                    "regionUrl": "https://unapproved.invalid"
                                },
                            },
                        ),
                        request(
                            "tools/call",
                            5,
                            {
                                "name": "update_issue",
                                "arguments": {
                                    "status": "resolved",
                                    "assignedTo": "test",
                                },
                            },
                        ),
                        request(
                            "tools/call",
                            6,
                            {
                                "name": "update_issue",
                                "arguments": {"status": "ignored"},
                            },
                        ),
                        request(
                            "tools/call",
                            7,
                            {
                                "name": "search_traces",
                                "arguments": {"timeSeries": {"axes": [{"yAxis": "count()"}]}},
                            },
                        ),
                        request(
                            "tools/call",
                            8,
                            {"name": "search_errors", "arguments": {"timeSeries": {}}},
                        ),
                    ]
                    replies = run_bridge("serve", discovery + invalid)
                    self.assertEqual(
                        replies[0]["result"]["protocolVersion"], "2025-11-25"
                    )
                    self.assertEqual(replies[1]["result"], {})
                    self.assertEqual(replies[2]["result"]["tools"], catalog)
                    self.assertTrue(all("error" in reply for reply in replies[3:]))
                    self.assertEqual(len(replies), 9)
                    self.assertEqual(proxy.tunnels, 0)
                    self.assertEqual(proxy.requests, [])

                    results = run_bridge(
                        "serve",
                        [
                            *discovery,
                            request("tools/call", 3, {"name": "whoami"}),
                            request("tools/call", 4, {"name": "whoami"}),
                        ],
                    )
                    self.assertEqual([r["id"] for r in results[-2:]], [3, 4])
                    self.assertTrue(all("result" in r for r in results[-2:]))
                    expected_methods = [
                        "initialize",
                        "notifications/initialized",
                        "tools/list",
                        "tools/call",
                    ]
                    self.assertEqual(
                        [r[0]["method"] for r in proxy.requests], expected_methods * 2
                    )
                    self.assertEqual(
                        [r[0].get("id") for r in proxy.requests], [1, None, 2, 3] * 2
                    )
                    self.assertEqual(proxy.tunnels, 8)
                    self.assertEqual(
                        [r[3] for r in proxy.requests],
                        [
                            None,
                            "synthetic-1",
                            "synthetic-1",
                            "synthetic-1",
                            None,
                            "synthetic-2",
                            "synthetic-2",
                            "synthetic-2",
                        ],
                    )
                    self.assertEqual(
                        [r[4] for r in proxy.requests],
                        ["2025-06-18", *["2025-03-26"] * 3] * 2,
                    )
                    self.assertTrue(
                        all(
                            r[1:3] == ("/mcp", f"Bearer {PLACEHOLDER}")
                            for r in proxy.requests
                        )
                    )

                    checked = run_bridge("check")
                    self.assertEqual(checked[0]["item_count"], 17)
                    self.assertEqual(
                        [r[0]["method"] for r in proxy.requests[-3:]],
                        expected_methods[:3],
                    )
                    changed = copy.deepcopy(catalog)
                    changed[0]["inputSchema"]["type"] = "array"
                    proxy.catalog = changed
                    failed = run_bridge(
                        "serve",
                        [
                            *discovery,
                            request("tools/call", 3, {"name": "whoami"}),
                        ],
                    )
                    self.assertIn("details withheld", failed[-1]["error"]["message"])
                    self.assertEqual(
                        [r[0]["method"] for r in proxy.requests[-3:]],
                        expected_methods[:3],
                    )
                    self.assertEqual(
                        sum(r[0]["method"] == "tools/call" for r in proxy.requests), 2
                    )
                    if sys.platform == "darwin":
                        proxy.catalog = live_catalog
                        desktop = DesktopMcp(
                            Path(temporary),
                            "sentry-mcp",
                            address,
                            ENDPOINT,
                            cert,
                            {
                                "SENTRY_MCP_CA": "{ca-file}",
                                "SENTRY_MCP_AUTH": PLACEHOLDER,
                            },
                        )

                        def run_desktop(mode, payload=""):
                            return subprocess.run(
                                [sys.executable, *desktop.arguments, mode],
                                env=desktop.env,
                                text=True,
                                input=payload,
                                capture_output=True,
                                timeout=15,
                                check=True,
                            ).stdout

                        before = len(proxy.requests)
                        self.assertEqual(
                            json.loads(run_desktop("list"))["result"]["tools"], catalog
                        )
                        listing = run_desktop(
                            "serve",
                            "".join(
                                json.dumps(message) + "\n"
                                for message in discovery + invalid
                            ),
                        )
                        self.assertEqual(len(listing.splitlines()), 9)
                        self.assertEqual(desktop.native_events(), [])
                        self.assertEqual(len(proxy.requests), before)
                        desktop.expired.touch()
                        call = request("tools/call", "first", {"name": "whoami"})
                        reply = json.loads(
                            run_desktop("serve", json.dumps(call) + "\n")
                        )
                        self.assertEqual(reply["id"], "first")
                        self.assertTrue(reply["result"]["isError"])
                        self.assertIn(
                            "sign-in required", reply["result"]["content"][0]["text"]
                        )
                        self.assertEqual(
                            desktop.native_events(), ["agent-vault sessions create"]
                        )
                        self.assertEqual(len(proxy.requests), before)
                        desktop.expired.unlink()
                        reply = json.loads(
                            run_desktop("serve", json.dumps(call) + "\n")
                        )
                        self.assertEqual(reply["id"], "first")
                        self.assertIn("result", reply)
                        self.assertFalse(reply["result"].get("isError", False))
                        self.assertEqual(
                            desktop.native_events(),
                            ["agent-vault sessions create"] * 2
                            + ["agent-vault run", "agent-vault sessions revoke"],
                        )
                        self.assertEqual(
                            [row[0]["method"] for row in proxy.requests[before:]],
                            expected_methods,
                        )
                finally:
                    proxy.shutdown()
                    worker.join(timeout=5)
