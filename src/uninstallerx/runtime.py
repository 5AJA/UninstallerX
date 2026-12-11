"""Start and stop a local llama.cpp server for the chooser. Works on Windows (release) and Linux (experiments).

The model and runtime are pinned in `docs/model-manifest.json`; `ManagedServer.start` refuses files whose SHA-256
differs from the manifest.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path


LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a system proxy


class RuntimeError_(RuntimeError):
    pass


@dataclass(frozen=True)
class Manifest:
    model_file: str
    model_sha256: str
    context_tokens: int
    threads: int
    minimum_free_ram_gib: float
    max_tokens: int = 32
    max_model_seconds: float = 600.0

    @staticmethod
    def load(path: Path) -> "Manifest":
        m = json.loads(path.read_text(encoding="utf-8"))
        serving = m["serving"]
        return Manifest(m["model"]["file"], m["model"]["sha256"].lower(), int(serving["context_tokens"]),
                        int(serving["threads"]), float(serving.get("minimum_free_ram_gib", 0)),
                        int(serving.get("max_tokens", 32)), float(serving.get("max_model_seconds", 600)))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ManagedServer:
    def __init__(self, server_exe: Path, model: Path, manifest: Manifest, *, verify: bool = True) -> None:
        self.server_exe, self.model, self.manifest, self.verify = server_exe, model, manifest, verify
        self.proc: subprocess.Popen | None = None
        self.port = 0
        self.api_key = secrets.token_hex(16)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self, timeout_s: float = 300.0, log: Path | None = None) -> None:
        if self.proc is not None and self.proc.poll() is None:
            raise RuntimeError_("model server is already running")
        if not self.server_exe.is_file() or not self.model.is_file():
            raise RuntimeError_("model runtime or model file is missing")
        if self.verify and sha256_file(self.model) != self.manifest.model_sha256:
            raise RuntimeError_("model file failed SHA-256 verification against the manifest")
        self.port = _free_port()
        args = [str(self.server_exe), "-m", str(self.model), "-c", str(self.manifest.context_tokens),
                "-t", str(self.manifest.threads), "-np", "1", "--host", "127.0.0.1", "--port", str(self.port),
                "--no-webui", "--reasoning", "off", "--api-key", self.api_key]
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        # Popen duplicates the handle for its child before returning. The parent
        # must close its copy on both success and launch failure.
        with (log.open("ab") if log else nullcontext(subprocess.DEVNULL)) as out:
            self.proc = subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                         creationflags=flags, cwd=str(self.server_exe.parent))
        deadline = time.monotonic() + timeout_s
        try:
            while time.monotonic() < deadline:
                if self.proc.poll() is not None:
                    raise RuntimeError_(f"model server exited with code {self.proc.returncode}")
                try:
                    with LOCAL.open(self.url + "/health", timeout=2) as r:
                        ready = r.status == 200
                except (urllib.error.URLError, OSError):
                    ready = False
                if ready:
                    # Another local program can take the port if the server fails to bind it and answer in its place.
                    # The answer counts only while our own server process is still running.
                    time.sleep(0.2)
                    if self.proc.poll() is not None:
                        raise RuntimeError_(f"model server exited with code {self.proc.returncode}")
                    return
                time.sleep(0.5)
            raise RuntimeError_("model server did not become ready in time")
        except BaseException:
            try:
                self.stop()
            except Exception:
                pass
            raise

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        self.proc = None

    def __enter__(self) -> "ManagedServer":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip() not in ("", "0", "false", "no")
