"""Expand bundled data templates with explicitly permitted inputs."""

import json
import re
from importlib.resources import files

import yaml

from .config import Error, Loader, fields, require


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate Sentry setting")
        result[key] = value
    return result


def sentry_settings():
    from .trust import directory, regular, state

    parent = state()
    try:
        directory(parent)
        path = regular(parent / "sentry-reader.json", private=True)
        with path.open("rb") as stream:
            data = stream.read(4097)
        require(len(data) <= 4096, "Sentry account settings exceed size limit")
        value = json.loads(data, object_pairs_hook=unique_fields)
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise Error(
            "Set up owner-only ~/.config/runbox/sentry-reader.json for Sentry templates"
        ) from None
    return fields(
        value,
        (
            "vault_instance",
            "vault_project",
            "vault_proxy",
            "source_environment",
            "source_path",
            "sentry_org",
        ),
    )


def expand(declaration):
    fields(declaration, ("uses", "with"))
    template = declaration["uses"]
    require(
        template in ("sentry-reader@1", "sentry-writer@1"),
        "Unknown built-in profile template",
    )
    reader = template == "sentry-reader@1"
    values = fields(
        declaration["with"],
        (
            "sentry_project",
            "vault_bundle",
            *(("infisical_source_project", "pinned_files") if reader else ()),
        ),
    )
    saved = sentry_settings()
    for slug in (saved["sentry_org"], values["sentry_project"]):
        require(
            isinstance(slug, str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", slug),
            "Invalid Sentry organization or project",
        )
    path = files(__package__).joinpath(
        "resources", "templates", template.replace("@", "-v") + ".yaml"
    )
    profile = yaml.load(path.read_text(encoding="utf-8"), Loader=Loader)
    profile["provider"].update(
        {
            "instance": saved["vault_instance"],
            "project-id": saved["vault_project"],
            "access-bundle": values["vault_bundle"],
        }
    )
    if reader:
        pinned = values["pinned_files"]
        require(
            isinstance(pinned, list) and "scripts/sentry-issues.mjs" in pinned,
            "Include scripts/sentry-issues.mjs in pinned_files",
        )
        profile["provider"]["source"].update(
            {
                "project-id": values["infisical_source_project"],
                "environment": saved["source_environment"],
                "secret-path": saved["source_path"],
            }
        )
        profile["execution"]["integrity"] = {"files": pinned}
    profile["session"]["proxy"] = saved["vault_proxy"]
    profile["environment"]["SENTRY_ORG"] = saved["sentry_org"]
    profile["environment"]["SENTRY_PROJECT"] = values["sentry_project"]
    return profile
