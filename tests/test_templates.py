import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import yaml

from runbox.config import Error, load
from runbox.trust import approve, verified
from tests.support import fixture


class SentryTemplateTests(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        home = Path(temporary).resolve()
        self.enterContext(patch("pathlib.Path.home", return_value=home))
        self.root, self.runtime, self.archive = fixture(home)
        name = Path("resources/templates/sentry-reader-v1.yaml")
        installed = self.archive.parent / name
        installed.parent.mkdir(parents=True, exist_ok=True)
        installed.write_bytes(
            (Path(__file__).resolve().parents[1] / "runbox" / name).read_bytes()
        )
        with ZipFile(self.archive, "w") as archive:
            archive.write(installed, f"runbox/{name}")
        reader = self.root / "scripts/sentry-issues.mjs"
        reader.parent.mkdir(exist_ok=True)
        reader.write_text("// synthetic reader\n")
        state = home / ".config/runbox"
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.settings = state / "sentry-reader.json"
        self.operator = {
            "vault_instance": "https://vault.example.com",
            "vault_project": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "vault_proxy": "127.0.0.1:8283",
            "source_environment": "dev",
            "source_path": "/",
            "sentry_org": "another-operator",
        }
        self.settings.write_text(json.dumps(self.operator))
        self.settings.chmod(0o600)
        self.config = self.root / ".runbox.yaml"
        self.declaration = {
            "uses": "sentry-reader@1",
            "with": {
                "sentry_project": "another-project",
                "vault_bundle": "another-sentry-read",
                "infisical_source_project": "11111111-2222-4333-8444-555555555555",
                "pinned_files": ["scripts/sentry-issues.mjs"],
            },
        }

    def resolve(self):
        self.config.write_text(
            yaml.safe_dump(
                {
                    "version": 1,
                    "default": "sentry",
                    "profiles": {"sentry": self.declaration},
                }
            )
        )
        return load(self.config)["profiles"]["sentry"]

    def test_operator_settings_are_part_of_the_approval(self):
        resolved = self.resolve()
        self.assertEqual(resolved["session"]["ttl"], "10m")
        self.assertEqual(resolved["environment"]["SENTRY_ORG"], "another-operator")
        self.assertEqual(resolved["provider"]["access-bundle"], "another-sentry-read")
        self.assertEqual(resolved["execution"]["sandbox"], "macos-command")
        approve(self.root, "sentry", resolved, self.runtime, self.archive)
        self.assertEqual(
            verified(self.root, "sentry", resolved, self.archive), self.runtime
        )
        self.settings.write_text(json.dumps({**self.operator, "sentry_org": "changed"}))
        with self.assertRaisesRegex(Error, "Resolved profile changed"):
            verified(self.root, "sentry", resolved, self.archive)
        with self.assertRaisesRegex(Error, "Approved files or scope changed"):
            verified(self.root, "sentry", self.resolve(), self.archive)

    def test_rejects_remote_templates_security_overrides_and_unsafe_settings(self):
        self.declaration["uses"] = "owner/repo/template.yaml@deadbeef"
        with self.assertRaisesRegex(Error, "Unknown built-in"):
            self.resolve()
        self.declaration["uses"] = "sentry-reader@1"
        self.declaration["with"]["sandbox"] = "none"
        with self.assertRaisesRegex(Error, "configuration fields"):
            self.resolve()
        del self.declaration["with"]["sandbox"]
        self.settings.chmod(0o644)
        with self.assertRaisesRegex(Error, "Unsafe file ownership or permissions"):
            self.resolve()
