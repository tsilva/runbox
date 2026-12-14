"""Built-in adapters. A provider change cannot replace the execution policy."""

import json
import re
import sys
from urllib.parse import quote
from uuid import UUID

from .config import require


def native_prefix(provider, runtime):
    if provider.get("type") == "runvault":
        require("infisical" not in runtime, "Ambiguous Runvault runtime")
        return [runtime["runvault"], "--socket=" + runtime["runvault-socket"]]
    require("runvault" not in runtime, "Unexpected Runvault runtime")
    return [
        runtime["infisical"],
        *(["--profile=" + provider["login-profile"]] if "login-profile" in provider else []),
    ]


class Infisical:
    @staticmethod
    def native_config(profile):
        provider = profile["provider"]
        value = {"version": 1, "general": {"domain": provider["instance"]}}
        if "source" in provider:
            value["secrets-management"] = provider["source"]
        return value

    @staticmethod
    def command(profile, runtime, child, *, existing_session=False):
        provider, session = profile["provider"], profile["session"]
        return [
            *native_prefix(provider, runtime),
            "agent-vault",
            "run",
            "--domain=" + provider["instance"],
            *(
                []
                if existing_session
                else [
                    "--project-id=" + provider["project-id"],
                    "--access-bundle=" + provider["access-bundle"],
                    "--ttl=" + session["ttl"],
                ]
            ),
            "--proxy=" + session["proxy"],
            "--ca-fingerprint=" + runtime["ca-fingerprint"],
            *(["--ca-file=" + runtime["ca-file"]] if provider.get("type") == "runvault" else []),
            "--no-ca-trust",
            "--silent",
            "--telemetry=false",
            "--no-skills",
            *(["--no-mcp-servers"] if provider.get("no-mcp-servers") else []),
            "--",
            *child,
        ]

    @staticmethod
    def create_lease(profile, runtime, *, timeout=65, allow_identity_cleanup=True):
        from .sessions import LoginRequired, _native, duration, expiry

        identifier = token = None
        try:
            value = json.loads(
                _native(
                    profile,
                    runtime,
                    [
                        "create",
                        "--project-id=" + profile["provider"]["project-id"],
                        "--access-bundle=" + profile["provider"]["access-bundle"],
                        "--ttl=" + profile["session"]["ttl"],
                        "-o",
                        "json",
                    ],
                    timeout=timeout,
                )
            )
            candidate = value["id"]
            require(str(UUID(candidate)) == candidate, "Invalid owned session identity")
            identifier = candidate
            candidate_token = value["token"]
            require(
                isinstance(candidate_token, str)
                and re.fullmatch(r"agv_[A-Za-z0-9_.-]+", candidate_token),
                "Invalid owned session capability",
            )
            token = candidate_token
            expiry(value["expiresAt"], duration(profile["session"]["ttl"]))
            return {key: value[key] for key in ("id", "token", "expiresAt")}
        except BaseException as exc:
            if identifier:
                try:
                    if allow_identity_cleanup:
                        Infisical.revoke_lease(profile, runtime, identifier)
                    elif token:
                        Infisical.revoke_lease(
                            profile, runtime, identifier, token=token, timeout=timeout
                        )
                    else:
                        raise ValueError("Missing validated session capability")
                except Exception:
                    print(
                        "Session cleanup could not be verified; finite expiry still applies",
                        file=sys.stderr,
                    )
            if isinstance(exc, LoginRequired) or not isinstance(exc, Exception):
                raise
            raise ValueError(
                "Owned session creation failed; private diagnostics withheld"
            ) from None

    @staticmethod
    def proxy_url(profile, lease):
        return (
            "http://x-agent-vault:"
            + quote(lease["token"], safe="")
            + "@"
            + profile["session"]["proxy"]
        )

    @staticmethod
    def session_environment(lease):
        return {"INFISICAL_AGENT_VAULT_SESSION_TOKEN": lease["token"]}

    @staticmethod
    def revoke_lease(profile, runtime, identifier, *, timeout=65, token=None):
        from .sessions import _native

        require(str(UUID(identifier)) == identifier, "Invalid owned session identity")
        arguments = ["revoke"] if token is not None else ["revoke", identifier]
        _native(profile, runtime, arguments, timeout=timeout, token=token)


class Runvault(Infisical):
    """The local broker implements the finite Agent Vault session contract."""


PROVIDERS = {"runvault": Runvault, "infisical": Infisical, "infisical-public-config": Infisical}
