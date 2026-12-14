"""Serve approved desktop MCP catalogs offline and lease access per call."""

import json
import os
import signal
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

from .config import Error, require
from .providers import PROVIDERS
from .runner import execute
from .sandbox import command
from .sessions import LoginRequired
from .trust import verified


MAX_BYTES = 8 * 1024 * 1024
ENVIRONMENT = {"HOME": str(Path.home()), "PATH": "/usr/bin:/bin"}
COMMANDS = {"sentry-mcp", "waxon-mcp"}


def handles(profile):
    execution = profile["execution"]
    name = execution.get("command")
    return (
        execution["sandbox"] == "macos-command"
        and name in COMMANDS
        and execution["argv"]
        == [
            "{python}",
            "-I",
            "-S",
            "-B",
            "{release}/resources/mcp-proxy.py",
            name + ".json",
        ]
    )


def capture(argv, cwd, payload, timeout, *, environment=None):
    with subprocess.Popen(
        argv,
        cwd=cwd,
        env={**ENVIRONMENT, **(environment or {})},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        try:
            output, _ = process.communicate(payload, timeout=timeout)
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                except ProcessLookupError:
                    process.wait()
    require(
        process.returncode == 0 and len(output) <= MAX_BYTES + 1,
        "MCP request failed; private diagnostics withheld",
    )
    return output


@contextmanager
def lease(root, name, profile, runtime, archive):
    require(
        verified(root, name, profile, archive) == runtime,
        "The approved MCP runtime changed; reconnect to use the current approval",
    )
    provider = PROVIDERS[profile["provider"]["type"]]
    current = provider.create_lease(
        profile, runtime, timeout=10, allow_identity_cleanup=False
    )
    try:
        yield provider.session_environment(current)
    finally:
        try:
            # Revoking by ID would let the native CLI open a login if it expired mid-call.
            provider.revoke_lease(
                profile, runtime, current["id"], timeout=5, token=current["token"]
            )
        except Exception:
            print(
                "MCP session cleanup could not be verified; finite expiry still applies",
                file=sys.stderr,
            )


def tool_error(request_id, message):
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {"isError": True, "content": [{"type": "text", "text": message}]},
    }


def messages():
    stream = sys.stdin.buffer
    while line := stream.readline(MAX_BYTES + 2):
        if len(line.rstrip(b"\n")) <= MAX_BYTES:
            yield line
        else:
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_BYTES + 2)


def run(root, name, profile, runtime, archive, mode, arguments, workspace):
    require(
        workspace is None
        and profile["provider"]["type"] in {"infisical", "runvault"}
        and set(profile["session"]) == {"ttl", "proxy"}
        and "services" not in profile,
        "Desktop MCP requires a reviewed broker session without auxiliary services",
    )
    action = arguments[-1] if mode == "run" else "check"
    require(
        action in {"serve", "list", "call", "check"}, "Unsupported desktop MCP action"
    )
    child, cwd = command(
        root, profile, runtime, archive, mode, arguments, network=action != "list"
    )
    if action == "list":
        print(capture(child, cwd, b"", 5).decode("utf-8"), end="")
        return 0

    provider = PROVIDERS[profile["provider"]["type"]]
    worker = provider.command(profile, runtime, child, existing_session=True)
    if action == "check":
        try:
            with lease(root, name, profile, runtime, archive) as environment:
                return execute(
                    worker, cwd, probe=mode == "probe", extra_environment=environment
                )
        except LoginRequired as exc:
            raise Error(str(exc)) from None

    local_profile = {
        **profile,
        "execution": {**profile["execution"], "arguments": [["local"]]},
    }
    local, local_cwd = command(
        root,
        local_profile,
        runtime,
        archive,
        "run",
        [arguments[0], "local"],
        network=False,
    )

    def respond(message, payload):
        request_id = message["id"]
        response = json.loads(capture(local, local_cwd, payload, 5))
        if response != {"run": True}:
            return response
        require(message.get("method") == "tools/call", "Unexpected MCP dispatch")
        with lease(root, name, profile, runtime, archive) as environment:
            data = (
                json.dumps(message["params"]).encode() if action == "call" else payload
            )
            output = capture(worker, cwd, data, 42, environment=environment)
            for value in environment.values():
                output = output.replace(value.encode(), b"<vault-session>")
            response = json.loads(output)
            require(
                response.get("id") == request_id, "Unexpected MCP response identity"
            )
            return response

    def stop(_number, _frame):
        raise KeyboardInterrupt()

    previous = signal.signal(signal.SIGTERM, stop)
    try:
        if action == "call":
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
            require(len(data) <= MAX_BYTES, "MCP request exceeded its bound")
            message = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": json.loads(data),
            }
            try:
                response = respond(message, json.dumps(message).encode())
            except LoginRequired as exc:
                raise Error(str(exc)) from None
            require(
                "error" not in response
                and not response.get("result", {}).get("isError"),
                "MCP request failed; private diagnostics withheld",
            )
            print(json.dumps(response))
            return 0

        for payload in messages():
            try:
                message = json.loads(payload)
            except (ValueError, RecursionError):
                continue
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                continue
            if type(message.get("id")) not in (int, str):
                continue
            try:
                response = respond(message, payload)
            except LoginRequired as exc:
                response = tool_error(message["id"], str(exc))
            except Exception:
                response = tool_error(
                    message["id"],
                    "MCP request failed. Verify the result before retrying a write.",
                )
            print(json.dumps(response), flush=True)
        return 0
    finally:
        signal.signal(signal.SIGTERM, previous)
