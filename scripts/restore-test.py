#!/usr/bin/env python3
"""Exercise a cold backup and the embedded SQLite migrations using the real binary."""
import contextlib
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


@contextlib.contextmanager
def running(binary, data):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    address = "127.0.0.1:" + str(port)
    base = "http://" + address
    # Keep this drill independent of a developer's production settings and credentials.
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEXUSNOC_")}
    env.update(NEXUSNOC_ADDR=address, NEXUSNOC_DATA_DIR=str(data), NEXUSNOC_PUBLIC_URL=base)
    # Windows terminate() bypasses the server's graceful shutdown handler.
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    proc = subprocess.Popen([binary, "serve"], env=env, stdout=subprocess.DEVNULL, creationflags=flags)
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    csrf = ""
    def call(path, body=None):
        nonlocal csrf
        req = urllib.request.Request(base + path, None if body is None else json.dumps(body).encode(),
                                     {"Content-Type": "application/json", "Origin": base, "X-CSRF-Token": csrf})
        with client.open(req, timeout=3) as resp:
            result = json.load(resp)
        if isinstance(result, dict) and "csrf" in result:
            csrf = result["csrf"]
        return result
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError("test server exited before readiness")
            try:
                if call("/readyz")["status"] == "ready":
                    break
            except urllib.error.URLError:
                time.sleep(.1)
        else:
            raise RuntimeError("readiness deadline exceeded")
        yield call
    finally:
        try:
            proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
            proc.wait(timeout=25)
        except (subprocess.TimeoutExpired, OSError):
            proc.kill()
            proc.wait()
            raise
        if proc.returncode:
            raise RuntimeError("test server shutdown failed")


def drill(old, new, root):
    source, restored = root / "original", root / "restored"
    password = secrets.token_urlsafe(24)
    login = {"email": "restore@example.test", "password": password}
    with running(old, source) as api:
        assert api("/api/v1/setup")["needed"]
        api("/api/v1/setup", {**login, "organization": "Recovery lab", "name": "Admin"})
        api("/api/v1/sites", {"name": "Restore evidence"})
        api("/api/v1/channels", {"name": "Offline drill", "kind": "webhook", "enabled": False,
                                "config": {"url": "https://restore.example.test/notify", "secret": secrets.token_hex(24)}})
    archive = shutil.make_archive(str(root / "backup"), "gztar", source)
    shutil.unpack_archive(archive, restored)
    assert hashlib.sha256((source/"secret.key").read_bytes()).digest() == hashlib.sha256((restored/"secret.key").read_bytes()).digest()
    with running(new, restored) as api:
        assert api("/api/v1/setup")["needed"] is False
        api("/api/v1/auth/login", login)
        assert [s["name"] for s in api("/api/v1/sites")] == ["Restore evidence"]
        assert api("/api/v1/channels")[0]["summary"] == "restore.example.test"
    with contextlib.closing(sqlite3.connect(restored/"nexusnoc.db")) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        print("Restored login, site, encrypted channel and key; SQLite integrity passed; schema", db.execute("SELECT max(version) FROM schema_migrations").fetchone()[0])


if __name__ == "__main__":
    new = str(Path(sys.argv[1]).resolve())
    old = str(Path(sys.argv[2]).resolve()) if len(sys.argv) > 2 else new
    with tempfile.TemporaryDirectory(prefix="nexusnoc-restore-") as tmp:
        drill(old, new, Path(tmp))
