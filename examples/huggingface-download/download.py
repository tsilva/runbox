"""One private, immutable Hub file per reviewed Runbox invocation."""

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
from urllib.parse import unquote, urlsplit

MARKER = "huggingface_read_proxy_placeholder"
HOST = "huggingface.co"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def get(target):
    proxy = urlsplit(os.environ["HTTPS_PROXY"])
    require(
        proxy.scheme == "http"
        and proxy.hostname == "127.0.0.1"
        and proxy.port
        and proxy.username
        and proxy.password
        and os.environ["HF_TOKEN"] == MARKER,
        "session",
    )
    auth = base64.b64encode(
        f"{unquote(proxy.username)}:{unquote(proxy.password)}".encode()
    ).decode()
    tls = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
    connection = http.client.HTTPSConnection(
        proxy.hostname, proxy.port, context=tls, timeout=90
    )
    connection.set_tunnel(HOST, 443, headers={"Proxy-Authorization": "Basic " + auth})
    try:
        connection.request(
            "GET",
            target,
            headers={
                "Authorization": "Bearer " + MARKER,
                "Accept-Encoding": "identity",
            },
        )
        response = connection.getresponse()
        require(
            response.status == 200
            and not response.getheader("Location")
            and response.getheader("Content-Encoding", "identity") == "identity",
            "Hub GET failed",
        )
        return response
    except Exception:
        connection.close()
        raise


def metadata(target):
    with get(target) as response:
        payload = response.read(8 * 1024**2 + 1)
    require(len(payload) <= 8 * 1024**2, "metadata too large")
    return json.loads(payload)


def download(args, owner):
    probe = args == ["check"]
    if not probe:
        require(
            len(args) == 7
            and args[0] == "download"
            and args[3] == "--repo-type"
            and args[4] in ("model", "dataset")
            and args[5] == "--revision",
            "arguments",
        )
        _, repo, name, _, kind, _, revision = args
        require(
            repo.startswith(owner + "/")
            and repo.count("/") == 1
            and len(name) <= 1024
            and all(
                re.fullmatch(r"[a-zA-Z0-9._-]{1,255}", s) and s not in (".", "..")
                for s in (repo.split("/")[1], *name.split("/"))
            )
            and re.fullmatch("[0-9a-f]{40}", revision),
            "invalid repository, file or revision",
        )
    require(metadata("/api/whoami-v2")["name"] == owner, "identity")
    if probe:
        return
    info = metadata(f"/api/{kind}s/{repo}/revision/{revision}?blobs=true")
    require(info["sha"] == revision and info["id"] == repo, "wrong revision")
    (item,) = [f for f in info["siblings"] if f["rfilename"] == name]
    size = item["size"]
    require(type(size) is int and 0 <= size <= 16 * 1024**3, "unsupported file size")
    lfs = item.get("lfs")
    if lfs:
        require(
            lfs["size"] == size and re.fullmatch("[0-9a-f]{64}", lfs["sha256"]),
            "LFS metadata",
        )
    prefix = "/datasets" if kind == "dataset" else ""
    action = "resolve" if lfs else "raw"
    target = f"{prefix}/{repo}/{action}/{revision}/{name}"
    digest = hashlib.sha256()
    blob = hashlib.sha1(f"blob {size}\0".encode(), usedforsecurity=False)
    count = 0
    with tempfile.NamedTemporaryFile(dir=".", delete=False) as out:
        tmp = Path(out.name)
        try:
            with get(target) as response:
                while data := response.read(1024**2):
                    count += len(data)
                    require(count <= size, "oversized")
                    digest.update(data)
                    if not lfs:
                        blob.update(data)
                    out.write(data)
            require(
                count == size
                and (
                    digest.hexdigest() == lfs["sha256"]
                    if lfs
                    else blob.hexdigest() == item["blobId"]
                ),
                "content mismatch",
            )
            out.flush()
            os.fsync(out.fileno())
            dest = Path.cwd() / digest.hexdigest()
            os.link(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)
    return dict(
        repo=repo,
        repo_type=kind,
        revision=revision,
        file=name,
        size=size,
        sha256=digest.hexdigest(),
        path=str(dest),
    )


if __name__ == "__main__":
    try:
        result = download(sys.argv[1:], os.environ["HF_DOWNLOAD_OWNER"])
        if result:
            print(json.dumps(result))
    except Exception as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": str(exc)
                    if type(exc) is ValueError
                    and str(exc)
                    in {
                        "arguments",
                        "invalid repository, file or revision",
                        "Hub GET failed",
                        "identity",
                        "wrong revision",
                        "content mismatch",
                        "oversized",
                    }
                    else type(exc).__name__,
                }
            )
        )
        raise SystemExit(1) from None
