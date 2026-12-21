"""Run the public updater API against two ephemeral, TLS-verified origins."""
import base64
import ctypes
import shutil
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading

if not (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
    sys.exit(77)

payload = b"\x7fELF" + b"x" * 90000
sha = hashlib.sha256(payload).hexdigest()
native = "--native" in sys.argv
portable = "--portable" in sys.argv
name = "payload.deb" if native else "payload.AppImage"
fmt = "linux_deb" if native else "linux_appimage"
token = secrets.token_hex(32)
errors = []
counts = {}
resume = {"resume", "range416", "changed", "ignored", "offset"}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, code, body=b"", length=None, **headers):
        self.send_response(code)
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.send_header("Content-Length", length if length is not None else len(body))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = self.path.split("/")
        auth = self.headers.get("Authorization")
        if self.server is storage:
            if auth or self.headers.get("Cookie"):
                errors.append("credentials on CDN")
            if parts[1] == "cookie":
                return self.send(200, b'{"version":"1.0.0","channel":"skip"}')
            repo = parts[1]
            if repo == "expired" or (repo == "cdn" and parts[2] == "1") or (repo == "resume" and parts[2] == "2"):
                return self.send(403)
            return self.package(repo)
        if self.path == "/api/v3/cookie":
            if not self.headers.get("Cookie") or not auth:
                errors.append("missing initial headers")
            return self.send(302, Location=f"{cdn}/cookie")
        repo = parts[5]
        expected = None if repo in {"public", "anonymous"} else "Bearer " + token
        if auth != expected:
            errors.append("incorrect API auth " + repo)
        if repo in {"hidden", "anonymous"}:
            return self.send(404)
        if len(parts) == 6:
            return self.send(200, b"{}")
        if parts[-1] == "latest":
            status = {"unauthorized": 401, "forbidden": 403, "missing": 404, "limited": 429}.get(repo)
            if status:
                return self.send(status)
            if repo == "secondary":
                return self.send(403, X_RateLimit_Remaining="0")
            names = [name, "SHA256SUMS.txt", name + ".sig"]
            if repo in {"manifest", "external"}:
                names = [name, "custom.json" if repo == "manifest" else "update-manifest.json"]
            if repo == "single":
                names[1] = name + ".sha256"
            if repo == "custom":
                names = [name, "custom.txt", "custom.sig"]
            assets = [dict(id=i, name=f, url=f"{api}/repos/fixture/{repo}/releases/assets/{i}",
                           browser_download_url=f"https://example.invalid/{f}") for i, f in enumerate(names, 1)]
            if repo == "untrusted":
                for item in assets:
                    item["url"] = f"{cdn}/unsafe"
                    item["browser_download_url"] = f"{cdn}/unsafe"
            assets[0].update(size=len(payload), digest="sha256:" + sha)
            return self.send(200, json.dumps(dict(assets=assets, tag_name="v2.0.0")).encode())
        if self.headers.get("Accept") != "application/octet-stream":
            errors.append("incorrect asset accept")
        if parts[-1] == "2":
            if repo == "sidecar404":
                return self.send(404)
            if repo in {"manifest", "external"}:
                url = f"{cdn}/external/1" if repo == "external" else f"https://example.invalid/{name}"
                asset = dict(platform="linux", arch=arch, format="linux_appimage", size=len(payload),
                             sha256=sha, ed25519_sig=signature, url=url)
                return self.send(200, json.dumps(dict(version="2.0.0", assets=[asset])).encode())
            digest = "0" * 64 if repo == "conflict" else sha
            return self.send(200, (digest if repo == "single" else digest + "  " + name).encode())
        if parts[-1] == "3":
            return self.send(200, b"invalid" if repo == "badsig" else signature.encode())
        if repo == "downgrade":
            return self.send(302, Location="http://127.0.0.1:1/rejected")
        if repo in {"expired", "cdn"} | resume:
            counts[repo] = counts.get(repo, 0) + 1
            return self.send(302, Location=f"{cdn}/{repo}/{counts[repo]}")
        self.package(repo)

    def package(self, repo):
        if repo in resume:
            if counts[repo] == 1:
                return self.send(200, payload[:10000], length=len(payload), ETag='"one"')
            if counts[repo] == 2 or repo == "resume":
                if self.headers.get("Range") != "bytes=10000-" or self.headers.get("If-Range") != '"one"':
                    errors.append("missing validators " + repo)
                if repo == "range416":
                    return self.send(416, Content_Range=f"bytes */{len(payload)}")
                if repo != "ignored":
                    start = 9999 if repo == "offset" else 10000
                    return self.send(206, payload[start:], ETag='"two"' if repo == "changed" else '"one"',
                                     Content_Range=f"bytes {start}-{len(payload)-1}/{len(payload)}")
            elif self.headers.get("Range"):
                errors.append("stale range on retry " + repo)
        self.send(200, payload[::-1] if repo == "badhash" else payload)


def https(context):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "https://127.0.0.1:" + str(server.server_port)


with tempfile.TemporaryDirectory() as tmp:
    executable = Path(sys.argv[1])
    if portable:
        if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0):
            raise OSError("Cannot wait for detached updater")
        os.umask(0o022)
        generator = Path(__file__).resolve().parents[1] / "tools" / "portable_manifest.py"
        app = Path(tmp, "application")
        update = Path(tmp, "payload")
        app.mkdir()
        shutil.copy(executable, app / "fixture")
        subprocess.run([sys.executable, generator, app, "--id", "org.example.fixture",
                        "--executable", "fixture"], check=True)
        update.mkdir()
        shutil.copy(executable, update / "fixture")
        (update / "updated").write_text("2")
        executable = app / "fixture"
        name, fmt = "payload-linux.zip", "portable_zip"
        sys.dont_write_bytecode = True
        from packaging_test import package
        archive, _ = package(update, Path(tmp, "package-build"))
        payload = archive.read_bytes()
        sha = hashlib.sha256(payload).hexdigest()

    def openssl(*args):
        return subprocess.check_output(["openssl", *args], cwd=tmp)

    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-x509",
            "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", "server.key", "-out", "ca.pem")
    openssl("genpkey", "-algorithm", "ED25519", "-out", "sign.key")
    public = openssl("pkey", "-in", "sign.key", "-pubout", "-outform", "DER")[-32:].hex()
    arch = {"x86_64": "x64", "aarch64": "arm64"}[os.uname().machine]
    Path(tmp, "message").write_text(f"huxerui-update-v1\n2.0.0\nlinux\n{arch}\n{fmt}\n{sha}\n{len(payload)}")
    signature = base64.b64encode(openssl("pkeyutl", "-sign", "-rawin", "-inkey", "sign.key", "-in", "message")).decode()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp + "/ca.pem", tmp + "/server.key")
    storage, cdn = https(context)
    origin, api = https(context)
    api += "/api/v3"
    cache = tmp + "/cache"
    env = dict(os.environ, TEST_ARCH=arch, TEST_API=api, TEST_CA=tmp + "/ca.pem", TEST_BEARER=token, TEST_KEY=public, TEST_CACHE=cache)
    subprocess.run([executable], env=env, check=True, timeout=60)
    if portable:
        while True:
            try:
                os.wait()
            except ChildProcessError:
                break
        if not (app / "healthy").exists() or list(Path(tmp).glob(".huxerui-update-*")):
            raise RuntimeError("Portable restart or health confirmation failed")
        if list(Path(cache).rglob("*.zip")):
            raise RuntimeError("Staged archive left after health confirmation")
    for path in Path(cache).rglob("*"):
        if path.is_file() and token.encode() in path.read_bytes():
            errors.append("cached credential")
    if errors or (not native and not portable and (counts.get("resume") != 3 or counts.get("cdn") != 2)):
        raise RuntimeError((counts, errors))
