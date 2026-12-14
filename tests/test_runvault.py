import copy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runbox.config import Error, resolve_profile
from runbox.providers import PROVIDERS
from runbox.sessions import _native
from runbox.trust import approve, verified
from tests.support import PROFILE, fixture


class RunvaultTests(unittest.TestCase):
    def setUp(self):
        self.raw = copy.deepcopy(PROFILE)
        del self.raw["provider"]["type"]
        self.raw["provider"]["instance"] = "https://app.infisical.com"
        self.profile = resolve_profile(self.raw)
        self.runtime = {
            "runvault": "/private/bin/runvault",
            "runvault-socket": "/private/issuer",
            "ca-file": "/private/ca.pem",
            "ca-fingerprint": "SHA256:fixture",
        }

    def test_default_and_explicit_provider(self):
        self.assertEqual(self.profile["provider"]["type"], "runvault")
        self.assertNotIn("type", self.raw["provider"])
        self.assertEqual(resolve_profile(PROFILE)["provider"]["type"], "infisical")
        self.raw["provider"]["login-profile"] = "native"
        with self.assertRaises(Error):
            resolve_profile(self.raw)

    def test_command_pins_socket_and_certificate(self):
        argv = PROVIDERS["runvault"].command(self.profile, self.runtime, ["example"])
        self.assertEqual(argv[:2], ["/private/bin/runvault", "--socket=/private/issuer"])
        self.assertIn("--ca-file=/private/ca.pem", argv)
        self.assertIn("--ttl=30m", argv)
        self.assertEqual(argv[-2:], ["--", "example"])
        with self.assertRaises(Error):
            PROVIDERS["runvault"].command(
                self.profile, {**self.runtime, "infisical": "/other"}, ["example"]
            )

    def test_session_failure_has_no_second_attempt(self):
        with patch("runbox.sessions.subprocess.run", return_value=subprocess.CompletedProcess(
            [], 1, "", "private"
        )) as run:
            with self.assertRaisesRegex(ValueError, "diagnostics withheld"):
                _native(self.profile, self.runtime, ["create"])
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][:2], ["/private/bin/runvault", "--socket=/private/issuer"])

    def test_runtime_pins_and_provider_mismatch(self):
        with tempfile.TemporaryDirectory() as name:
            home = Path(name).resolve()
            root, runtime, archive = fixture(home)
            runtime["runvault"] = runtime.pop("infisical")
            runtime["runvault-socket"] = str(home / "issuer")
            with patch("pathlib.Path.home", return_value=home):
                with self.assertRaises(Error):
                    approve(root, "dev", PROFILE, runtime, archive)
                approve(root, "dev", self.profile, runtime, archive)
                self.assertEqual(verified(root, "dev", self.profile, archive), runtime)
                Path(runtime["runvault"]).write_text("changed")
                with self.assertRaises(Error):
                    verified(root, "dev", self.profile, archive)
