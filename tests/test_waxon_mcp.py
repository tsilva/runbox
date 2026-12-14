"""Exercise the Waxon bridge with the real MCP SDK and a synthetic HTTPS proxy."""

import asyncio
import base64
import copy
from http.server import BaseHTTPRequestHandler
import importlib.util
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
HOST = "waxon.example.test"
ENDPOINT = f"https://{HOST}/api/mcp"
PLACEHOLDER = "waxon_mcp_public_placeholder"


class WaxonHTTPFixture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = request["method"]
        self.server.requests.append((method, self.path, self.headers["Authorization"]))
        if method == "notifications/initialized":
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "initialize":
            result = {
                "protocolVersion": request["params"]["protocolVersion"],
                "serverInfo": {"name": "synthetic-waxon", "version": "1"},
                "capabilities": {"tools": {}},
            }
        elif method == "tools/list":
            result = {"tools": self.server.catalog}
        elif method == "tools/call":
            self.server.calls.append(request["params"])
            result = {
                "content": [{"type": "text", "text": "synthetic result"}],
                "structuredContent": {
                    "questions": [],
                    "searchMode": None,
                    "signals": None,
                },
            }
        else:
            self.send_error(405)
            return
        body = json.dumps(
            {"jsonrpc": "2.0", "id": request["id"], "result": result}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class WaxonConnectFixture(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        with self.request.makefile("rb") as request:
            line = request.readline()
            if not line.startswith(f"CONNECT {HOST}:443 ".encode()):
                return
            headers = []
            for header in request:
                if header == b"\r\n":
                    break
                headers.append(header.lower())
        if not any(h.startswith(b"proxy-authorization: basic ") for h in headers):
            return
        self.server.tunnels.append(threading.Event())
        finished = self.server.tunnels[-1]
        self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        try:
            with self.server.context.wrap_socket(self.request, server_side=True) as tls:
                WaxonHTTPFixture(tls, self.client_address, self.server)
        finally:
            finished.set()


@unittest.skipUnless(
    importlib.util.find_spec("mcp"), "Requires the reviewed Waxon MCP SDK"
)
class WaxonBridgeTests(unittest.IsolatedAsyncioTestCase):
    async def test_local_discovery_and_on_demand_https_with_contract_check(self):
        from mcp import ClientSession, StdioServerParameters
        import mcp
        from mcp.client.stdio import stdio_client

        with tempfile.TemporaryDirectory(prefix="runbox-waxon-test-") as temporary:
            directory = Path(temporary)
            cert, key = directory / "fixture.pem", directory / "fixture.key"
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
                ("127.0.0.1", 0), WaxonConnectFixture
            ) as proxy:
                proxy.daemon_threads = True
                proxy.context = context
                proxy.tunnels, proxy.requests, proxy.calls = [], [], []
                thread = threading.Thread(target=proxy.serve_forever, daemon=True)
                thread.start()
                try:
                    address = f"127.0.0.1:{proxy.server_address[1]}"
                    policy = {
                        "profile": {
                            "environment": {"MCP_ENDPOINT": ENDPOINT},
                            "session": {"proxy": address},
                        },
                        "runtime": {
                            "ca-file": str(cert),
                            "imports": [str(Path(mcp.__file__).resolve().parents[1])],
                        },
                    }
                    proxy_url = f"http://fixture:synthetic@{address}"
                    parameters = StdioServerParameters(
                        command=sys.executable,
                        args=["-I", "-S", "-B", str(BRIDGE), "waxon-mcp.json", "serve"],
                        env={
                            "RUNBOX_POLICY": base64.urlsafe_b64encode(
                                json.dumps(policy).encode()
                            ).decode(),
                            "HTTP_PROXY": proxy_url,
                            "HTTPS_PROXY": proxy_url,
                            "MCP_ENDPOINT": ENDPOINT,
                            "WAXON_MCP_CA": str(cert),
                            "WAXON_MCP_TOKEN": PLACEHOLDER,
                        },
                    )
                    desktop = None
                    if sys.platform == "darwin" and importlib.util.find_spec("yaml"):
                        desktop = DesktopMcp(
                            directory,
                            "waxon-mcp",
                            address,
                            ENDPOINT,
                            cert,
                            {
                                "WAXON_MCP_CA": "{ca-file}",
                                "WAXON_MCP_TOKEN": PLACEHOLDER,
                            },
                            policy["runtime"]["imports"],
                        )
                        desktop.expired.touch()
                        parameters = StdioServerParameters(
                            command=sys.executable,
                            args=[*desktop.arguments, "serve"],
                            env=desktop.env,
                        )
                    async with asyncio.timeout(20):
                        async with stdio_client(parameters) as (read, write):
                            async with ClientSession(read, write) as client:
                                await client.initialize()
                                tools = (await client.list_tools()).tools
                                self.assertEqual(
                                    {tool.name for tool in tools},
                                    {
                                        "search_questions",
                                        "check_questions",
                                        "add_questions",
                                    },
                                )
                                self.assertEqual(
                                    (await client.list_tools()).tools, tools
                                )
                                self.assertTrue(
                                    (await client.call_tool("unapproved", {})).isError
                                )
                                self.assertTrue(
                                    (
                                        await client.call_tool(
                                            "search_questions", {"query": 123}
                                        )
                                    ).isError
                                )
                                self.assertEqual(proxy.tunnels, [])
                                self.assertEqual(proxy.requests, [])
                                if desktop:
                                    self.assertEqual(desktop.native_events(), [])
                                    for _ in range(2):
                                        denied = await client.call_tool(
                                            "search_questions", {"query": "expired"}
                                        )
                                        self.assertTrue(denied.isError)
                                        self.assertIn(
                                            "sign-in required", denied.content[0].text
                                        )
                                        self.assertNotIn(
                                            "fixture-private", denied.content[0].text
                                        )
                                        self.assertEqual(
                                            (await client.list_tools()).tools, tools
                                        )
                                    self.assertEqual(
                                        desktop.native_events(),
                                        ["agent-vault sessions create"] * 2,
                                    )
                                    self.assertEqual(proxy.requests, [])
                                    desktop.expired.unlink()
                                proxy.catalog = [
                                    t.model_dump(mode="json", exclude_none=True)
                                    for t in tools
                                ]
                                for query in ("synthetic first", "synthetic second"):
                                    before = len(proxy.tunnels)
                                    result = await client.call_tool(
                                        "search_questions", {"query": query}
                                    )
                                    self.assertFalse(result.isError)
                                    opened = proxy.tunnels[before:]
                                    self.assertTrue(opened)
                                    for finished in opened:
                                        self.assertTrue(
                                            await asyncio.to_thread(finished.wait, 2)
                                        )
                                handshake = [
                                    "initialize",
                                    "notifications/initialized",
                                    "tools/list",
                                ]
                                self.assertEqual(
                                    [method for method, _, _ in proxy.requests],
                                    [*handshake, "tools/call"] * 2,
                                )
                                if desktop:
                                    self.assertEqual(
                                        desktop.native_events(),
                                        ["agent-vault sessions create"] * 2
                                        + [
                                            "agent-vault sessions create",
                                            "agent-vault run",
                                            "agent-vault sessions revoke",
                                        ]
                                        * 2,
                                    )
                                self.assertEqual(
                                    proxy.calls,
                                    [
                                        {
                                            "name": "search_questions",
                                            "arguments": {"query": query},
                                        }
                                        for query in (
                                            "synthetic first",
                                            "synthetic second",
                                        )
                                    ],
                                )
                                changed = copy.deepcopy(proxy.catalog)
                                changed[0]["inputSchema"]["type"] = "array"
                                proxy.catalog = changed
                                self.assertTrue(
                                    (
                                        await client.call_tool(
                                            "search_questions",
                                            {"query": "contract drift"},
                                        )
                                    ).isError
                                )
                                self.assertTrue(
                                    await asyncio.to_thread(proxy.tunnels[-1].wait, 2)
                                )
                                self.assertEqual(len(proxy.calls), 2)
                                self.assertEqual(
                                    [r[0] for r in proxy.requests][-3:], handshake
                                )
                                self.assertTrue(
                                    all(
                                        path == "/api/mcp"
                                        and auth == f"Bearer {PLACEHOLDER}"
                                        for _, path, auth in proxy.requests
                                    )
                                )
                finally:
                    await asyncio.to_thread(proxy.shutdown)
                    thread.join(timeout=5)
