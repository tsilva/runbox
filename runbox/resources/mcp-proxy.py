"""Serve reviewed MCP catalogs locally and forward allowed calls through Runbox."""

import asyncio
import base64
import http.client
import json
import logging
import os
from pathlib import Path
import ssl
import sys
from contextlib import asynccontextmanager
from urllib.parse import unquote, urlsplit


MAX_BYTES = 8 * 1024 * 1024
UPSTREAM_PROTOCOL = "2025-06-18"
LOCAL_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MODES = {"serve", "check", "list", "call", "local"}
CONFIGS = {"sentry-mcp.json", "waxon-mcp.json"}


def settings(config, policy):
    endpoint_value = policy["profile"]["environment"]["MCP_ENDPOINT"]
    endpoint = urlsplit(endpoint_value)
    if (
        os.environ.get("MCP_ENDPOINT") != endpoint_value
        or endpoint.scheme != "https"
        or not endpoint.hostname
        or endpoint.port not in (None, 443)
        or endpoint.username
        or endpoint.password
        or endpoint.query
        or endpoint.fragment
        or not endpoint.path.startswith("/")
        or "%" in endpoint.path
        or any(part in (".", "..") for part in endpoint.path.split("/"))
    ):
        raise ValueError("Expected the approved HTTPS MCP endpoint")
    if os.environ.get(config["auth_environment"]) != config["placeholder"]:
        raise ValueError("Expected the reviewed public placeholder")
    if any(os.environ.get(name) for name in config.get("forbidden_environment", [])):
        raise ValueError("Unexpected inherited service credentials")
    if os.environ.get("NO_PROXY") or os.environ.get("no_proxy"):
        raise ValueError("Proxy bypasses are not permitted")
    expected = urlsplit("http://" + policy["profile"]["session"]["proxy"])
    raw = os.environ.get("HTTPS_PROXY", "")
    proxy = urlsplit(raw)
    if (
        proxy.scheme != "http"
        or proxy.hostname != expected.hostname
        or proxy.port != expected.port
        or not proxy.username
        or not proxy.password
        or proxy.query
        or proxy.fragment
        or proxy.path not in ("", "/")
        or os.environ.get("HTTP_PROXY") != raw
    ):
        raise ValueError("Expected the reviewed scoped proxy")
    ca = Path(os.environ[config["ca_environment"]])
    if ca != Path(policy["runtime"]["ca-file"]) or not ca.is_file():
        raise ValueError("Unexpected public CA binding")
    return proxy, ca, endpoint


def validate_arguments(rules, name, arguments):
    for key, values in rules.get("optional_values", {}).items():
        if key in arguments and arguments[key] not in values:
            raise ValueError("Argument value is outside the reviewed profile")
    for key, suffixes in rules.get("https_domain_suffixes", {}).items():
        if key not in arguments:
            continue
        if not isinstance(arguments[key], str):
            raise ValueError("Expected an HTTPS URL")
        url = urlsplit(arguments[key])
        if (
            url.scheme != "https"
            or url.username is not None
            or url.password is not None
            or not url.hostname
            or not any(
                url.hostname == suffix or url.hostname.endswith("." + suffix)
                for suffix in suffixes
            )
        ):
            raise ValueError("URL is outside the reviewed profile")
    rule = rules.get("tools", {}).get(name, {})
    if "allowed_fields" in rule and set(arguments).difference(rule["allowed_fields"]):
        raise ValueError("Argument field is outside the reviewed profile")
    required = dict(rule.get("required_values", {}))
    for condition in rule.get("conditional_values", []):
        if all(arguments.get(key) == value for key, value in condition["when"].items()):
            required.update(condition["require"])
    if any(
        key not in arguments or arguments[key] not in values
        for key, values in required.items()
    ):
        raise ValueError("Expected the reviewed argument values")


def reviewed_schema(schema, rule):
    if not rule.get("project_schema"):
        return schema
    properties = {
        k: dict(v)
        for k, v in schema["properties"].items()
        if k in rule["allowed_fields"]
    }
    values = dict(rule.get("required_values", {}))
    for condition in rule.get("conditional_values", []):
        values.update(condition["require"])
    for field, choices in values.items():
        if field in properties:
            # Intersect with the live enum when present, preserving the reviewed order.
            observed = properties[field].get("enum", choices)
            properties[field]["enum"] = [v for v in choices if v in observed]
    return {**schema, "properties": properties}


class PostTransport:
    def __init__(self, settings, config):
        self.proxy, ca, self.endpoint = settings
        self.config = config
        self.tls = ssl.create_default_context(cafile=str(ca))
        self.session = None
        self.protocol = UPSTREAM_PROTOCOL

    def request(self, message):
        method = message.get("method")
        if method not in {
            "initialize",
            "ping",
            "notifications/initialized",
            "notifications/cancelled",
            "tools/list",
            "tools/call",
        }:
            raise ValueError("MCP method is outside the reviewed profile")
        connection = http.client.HTTPSConnection(
            self.proxy.hostname, self.proxy.port, context=self.tls, timeout=25
        )
        credential = (
            unquote(self.proxy.username or "") + ":" + unquote(self.proxy.password)
        )
        connection.set_tunnel(
            self.endpoint.hostname,
            443,
            headers={
                "Proxy-Authorization": "Basic "
                + base64.b64encode(credential.encode()).decode(),
            },
        )
        headers = {
            "Authorization": "Bearer " + self.config["placeholder"],
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol,
        }
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        try:
            connection.request("POST", self.endpoint.path, json.dumps(message), headers)
            response = connection.getresponse()
            if response.status not in {200, 202, 204}:
                raise ValueError("MCP request rejected: HTTP " + str(response.status))
            self.session = response.getheader("Mcp-Session-Id") or self.session
            if "id" not in message or response.status in {202, 204}:
                return None
            if "text/event-stream" in response.getheader("Content-Type", ""):
                parts, size = [], 0
                while True:
                    line = response.readline(MAX_BYTES + 1)
                    size += len(line)
                    if size > MAX_BYTES:
                        raise ValueError("MCP response exceeded its bound")
                    if not line:
                        raise ValueError("MCP stream ended before a response")
                    if line.startswith(b"data:"):
                        parts.append(line[5:].strip())
                    if line.strip() == b"" and parts:
                        result = json.loads(b"\n".join(parts))
                        parts = []
                        if result.get("id") == message["id"]:
                            break
            else:
                body = response.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    raise ValueError("MCP response exceeded its bound")
                result = json.loads(body)
            if result.get("id") != message["id"]:
                raise ValueError("Unexpected MCP response identity")
            if method == "initialize":
                self.protocol = result.get("result", {}).get(
                    "protocolVersion", self.protocol
                )
            return result
        finally:
            connection.close()


def initialize(remote):
    response = remote.request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": UPSTREAM_PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": remote.config["server_name"], "version": "1.0"},
            },
        }
    )
    if "error" in response:
        raise ValueError("MCP initialization failed")
    remote.request({"jsonrpc": "2.0", "method": "notifications/initialized"})


class SDKTransport:
    """Use Waxon's reviewed runtime for Streamable HTTP session handling."""

    def __init__(self, imports):
        for directory in reversed(imports):
            sys.path.insert(0, directory)
        import httpx
        from jsonschema.validators import validator_for
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client
        from referencing import Registry

        self.httpx = httpx
        self.session = ClientSession
        self.stream = streamablehttp_client
        self.validator_for = validator_for
        self.registry = Registry()

    def validators(self, catalog):
        return {
            name: self.validator_for(tool["inputSchema"])(
                tool["inputSchema"], registry=self.registry
            )
            for name, tool in catalog.items()
        }

    @asynccontextmanager
    async def connect(self, settings, placeholder):
        proxy, ca, endpoint = settings
        tls = ssl.create_default_context(cafile=str(ca))

        def client_factory(headers=None, timeout=None, auth=None):
            return self.httpx.AsyncClient(
                headers=headers,
                timeout=timeout or 30,
                auth=auth,
                verify=tls,
                proxy=proxy.geturl(),
                trust_env=False,
                follow_redirects=False,
            )

        async with self.stream(
            endpoint.geturl(),
            headers={"Authorization": "Bearer " + placeholder},
            timeout=20,
            httpx_client_factory=client_factory,
        ) as (read, write, _):
            async with self.session(read, write) as session:
                await session.initialize()
                yield session


class Proxy:
    def __init__(self, config, policy, *, offline=False):
        self.config = config
        self.rules = config["argument_rules"]
        self.name = config["server_name"]
        self.catalog = {tool["name"]: tool for tool in config["catalog"]}
        if not self.catalog or len(self.catalog) != len(config["catalog"]):
            raise ValueError("Expected a reviewed tool catalog with unique names")
        self.settings = None if offline else settings(config, policy)
        self.imports = policy["runtime"].get("imports", [])
        self.uses_sdk = config["transport"] == "sdk"
        if not self.uses_sdk and config["transport"] != "stdlib":
            raise ValueError("Unknown MCP transport")
        self.sdk = None
        self.validators = None

    def sdk_transport(self):
        if self.sdk is None:
            self.sdk = SDKTransport(self.imports)
        return self.sdk

    def validate(self, params):
        if not isinstance(params, dict):
            raise ValueError("Expected MCP tool parameters")
        name, arguments = params.get("name"), params.get("arguments", {})
        if (
            not isinstance(name, str)
            or name not in self.catalog
            or not isinstance(arguments, dict)
        ):
            raise ValueError("Tool or arguments are outside the reviewed profile")
        if set(params) - {"name", "arguments", "_meta"}:
            raise ValueError("Unexpected MCP tool parameters")
        validate_arguments(self.rules, name, arguments)
        if self.rules.get("validate_input_schema"):
            if self.validators is None:
                self.validators = self.sdk_transport().validators(self.catalog)
            self.validators[name].validate(arguments)

    def verify_catalog(self, tools):
        allowed = [tool for tool in tools if tool["name"] in self.catalog]
        if (
            len(allowed) != len(self.catalog)
            or {t["name"] for t in allowed} != self.catalog.keys()
        ):
            raise ValueError("The reviewed tool set is unavailable")
        for tool in allowed:
            name = tool["name"]
            reviewed = self.catalog[name]
            rule = self.rules.get("tools", {}).get(name, {})
            if (
                reviewed_schema(tool["inputSchema"], rule) != reviewed["inputSchema"]
                or tool.get("outputSchema") != reviewed.get("outputSchema")
                or tool.get("annotations") != reviewed.get("annotations")
            ):
                raise ValueError("The reviewed MCP tool contract has changed")

    async def upstream(self, params=None):
        if self.uses_sdk:
            async with self.sdk_transport().connect(
                self.settings, self.config["placeholder"]
            ) as session:
                listing = await session.list_tools()
                self.verify_catalog(
                    [
                        tool.model_dump(mode="json", exclude_none=True)
                        for tool in listing.tools
                    ]
                )
                if params is None:
                    return None
                result = await session.call_tool(
                    params["name"], params.get("arguments", {})
                )
                if result.isError:
                    raise ValueError("Upstream MCP error")
                return {"result": result.model_dump(mode="json", exclude_none=True)}

        remote = PostTransport(self.settings, self.config)
        initialize(remote)
        listing = remote.request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.verify_catalog(listing.get("result", {}).get("tools", []))
        if params is None:
            return None
        response = remote.request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": params}
        )
        if response is None:
            raise ValueError("Expected an MCP tool response")
        return response

    def call(self, request_id, params):
        self.validate(params)
        response = asyncio.run(self.upstream(params))
        return {**response, "jsonrpc": "2.0", "id": request_id}

    def list_tools(self):
        return {"tools": list(self.catalog.values())}

    def handle(self, message, *, local=False):
        if "id" not in message:
            return None
        method, params = message.get("method"), message.get("params", {})
        request_id = message["id"]
        if method == "tools/call":
            if local:
                self.validate(params)
                return {"run": True}
            return self.call(request_id, params)
        if method == "initialize":
            requested = params.get("protocolVersion")
            protocol = requested if requested in LOCAL_PROTOCOLS else LOCAL_PROTOCOLS[0]
            result = {
                "protocolVersion": protocol,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.name, "version": "1.0"},
            }
        elif method == "tools/list":
            if params.get("cursor") is not None:
                raise ValueError("The local tool catalog has one page")
            result = self.list_tools()
        elif method == "ping":
            result = {}
        else:
            raise ValueError("MCP method is outside the reviewed profile")
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def serve(self):
        for line in sys.stdin:
            response = self.response(line)
            if response is not None:
                print(response, flush=True)

    def response(self, line, *, local=False):
        message = None
        try:
            if len(line) > MAX_BYTES:
                raise ValueError("Request exceeded its bound")
            message = json.loads(line)
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                raise ValueError("Expected an MCP JSON-RPC message")
            response = self.handle(message, local=local)
            if response is None:
                return None
            encoded = json.dumps(response)
            if len(encoded) > MAX_BYTES:
                raise ValueError("Response exceeded its bound")
            return encoded
        except Exception:
            if not isinstance(message, dict) or "id" not in message:
                return None
            response = {"jsonrpc": "2.0", "id": message["id"]}
            if self.uses_sdk and message.get("method") == "tools/call":
                text = "MCP request failed; details withheld."
                if not local:
                    text += " Verify the result before retrying with the same idempotency key."
                response["result"] = {
                    "isError": True,
                    "content": [{"type": "text", "text": text}],
                }
            else:
                response["error"] = {
                    "code": -32603,
                    "message": "MCP request failed; details withheld",
                }
            return json.dumps(response)

    def run(self, mode):
        if mode == "serve":
            self.serve()
        elif mode == "local":
            response = self.response(sys.stdin.read(MAX_BYTES + 1), local=True)
            if response is not None:
                print(response)
        elif mode == "list":
            print(json.dumps({"jsonrpc": "2.0", "id": 2, "result": self.list_tools()}))
        elif mode == "call":
            data = sys.stdin.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("Request exceeded its bound")
            print(json.dumps(self.call(2, json.loads(data))))
        elif mode == "check":
            asyncio.run(self.upstream())
            print(
                json.dumps(
                    {
                        "ok": True,
                        "read_only": True,
                        "credential_mode": "public-placeholder",
                        "item_count": len(self.catalog),
                    }
                )
            )


def main():
    logging.disable(logging.CRITICAL)
    config_name, mode = sys.argv[1:]
    if config_name not in CONFIGS or mode not in MODES:
        raise ValueError("Expected a reviewed MCP configuration and mode")
    config = json.loads(Path(__file__).with_name(config_name).read_text())
    policy = json.loads(base64.urlsafe_b64decode(os.environ["RUNBOX_POLICY"]))
    Proxy(config, policy, offline=mode in {"local", "list"}).run(mode)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        reason = "MCP request failed; provider details withheld"
        if sys.argv[-1:] == ["serve"]:
            print(reason, file=sys.stderr)
        else:
            print(json.dumps({"ok": False, "reason": reason}))
        sys.exit(1)
