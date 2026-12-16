"""Private reads are pinned, authenticated and committed only after verification."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = (
    Path(__file__).resolve().parents[1] / "examples/huggingface-download/download.py"
)
download = runpy.run_path(str(SCRIPT))["download"]
REV = "a" * 40
ARGS = [
    "download",
    "example/data",
    "file.bin",
    "--repo-type",
    "dataset",
    "--revision",
    REV,
]


class DownloadTests(unittest.TestCase):
    def test_invalid_args_before_network(self):
        with patch.dict(download.__globals__, get=lambda _: self.fail("network")):
            for index, value in [
                (0, "upload"),
                (1, "another/data"),
                (2, "../x"),
                (2, "x%2fy"),
                (2, "/x"),
                (2, "x?redirect"),
                (4, "space"),
                (6, "main"),
            ]:
                args = ARGS.copy()
                args[index] = value
                with self.assertRaises(ValueError):
                    download(args, "example")

    def test_integrity_and_no_overwrite(self):
        original = b"published bytes"
        expected = hashlib.sha256(original).hexdigest()
        file = dict(rfilename="file.bin", size=len(original))
        info = dict(id="example/data", sha=REV, siblings=[file])

        def request(target):
            if target == "/api/whoami-v2":
                return io.BytesIO(b'{"name":"example"}')
            if target == f"/api/datasets/example/data/revision/{REV}?blobs=true":
                return io.BytesIO(json.dumps(info).encode())
            self.assertEqual(target, f"/datasets/example/data/{action}/{REV}/file.bin")
            return io.BytesIO(body)

        for action in ["resolve", "raw"]:
            if action == "resolve":
                file["lfs"] = dict(size=len(original), sha256=expected)
            else:
                file.pop("lfs")
                file["blobId"] = hashlib.sha1(
                    f"blob {len(original)}\0".encode() + original,
                    usedforsecurity=False,
                ).hexdigest()
            with (
                tempfile.TemporaryDirectory() as root,
                contextlib.chdir(root),
                patch.dict(download.__globals__, get=request),
            ):
                for body in [original[:-1], original + b"!", b"x" * len(original)]:
                    with self.assertRaises(ValueError):
                        download(ARGS, "example")
                    self.assertFalse(list(Path().iterdir()))
                body = original
                receipt = download(ARGS, "example")
                self.assertEqual(receipt["sha256"], expected)
                self.assertEqual(Path(receipt["path"]).read_bytes(), body)
                with self.assertRaises(FileExistsError):
                    download(ARGS, "example")
                self.assertEqual(list(Path().iterdir()), [Path(expected)])
