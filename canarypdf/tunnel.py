"""Cross-platform Cloudflare Tunnel integration and auto-installer."""
from __future__ import annotations

import io
import os
import platform
import re
import shutil
import subprocess
import tarfile
import time
import urllib.request
from pathlib import Path
from typing import Optional, Tuple

_CLOUDFLARED_URL_RE = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")
_GITHUB_RELEASES_BASE = "https://github.com/cloudflare/cloudflared/releases/latest/download/"


def get_cloudflared_path() -> Optional[str]:
    """Find existing cloudflared binary on PATH or standard directories."""
    # 1. System PATH
    for name in ["cloudflared", "cloudflared.exe"]:
        resolved = shutil.which(name)
        if resolved and os.path.isfile(resolved) and os.access(resolved, os.X_OK):
            return resolved

    # 2. User local cache (~/.canarypdf/bin/)
    user_bin = Path.home() / ".canarypdf" / "bin"
    for name in ["cloudflared", "cloudflared.exe"]:
        cand = user_bin / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)

    # 3. Workspace local bin (<repo>/bin/)
    repo_bin = Path(__file__).resolve().parent.parent / "bin"
    for name in ["cloudflared", "cloudflared.exe"]:
        cand = repo_bin / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)

    # 4. Known system locations
    system_paths = [
        "/opt/homebrew/bin/cloudflared",
        "/usr/local/bin/cloudflared",
        "/usr/bin/cloudflared",
        r"C:\Program Files\cloudflared\cloudflared.exe",
        r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
    ]
    for path in system_paths:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path

    return None


def get_download_info() -> Tuple[str, bool, str]:
    """Determine official cloudflared release URL, archive type, and target filename."""
    system = platform.system().lower()
    machine = platform.machine().lower()

    if system == "darwin":
        is_tgz = True
        dest_name = "cloudflared"
        if machine in ("arm64", "aarch64"):
            asset = "cloudflared-darwin-arm64.tgz"
        else:
            asset = "cloudflared-darwin-amd64.tgz"
    elif system == "windows":
        is_tgz = False
        dest_name = "cloudflared.exe"
        if machine in ("amd64", "x86_64"):
            asset = "cloudflared-windows-amd64.exe"
        else:
            asset = "cloudflared-windows-386.exe"
    elif system == "linux":
        is_tgz = False
        dest_name = "cloudflared"
        if machine in ("arm64", "aarch64"):
            asset = "cloudflared-linux-arm64"
        elif "arm" in machine:
            asset = "cloudflared-linux-arm"
        elif machine in ("i386", "i686", "x86"):
            asset = "cloudflared-linux-386"
        else:
            asset = "cloudflared-linux-amd64"
    else:
        raise RuntimeError(f"Unsupported operating system: {system} {machine}")

    url = _GITHUB_RELEASES_BASE + asset
    return url, is_tgz, dest_name


def install_cloudflared(console=None) -> str:
    """Download and install standalone official cloudflared binary to ~/.canarypdf/bin/."""
    url, is_tgz, dest_name = get_download_info()
    install_dir = Path.home() / ".canarypdf" / "bin"
    install_dir.mkdir(parents=True, exist_ok=True)
    dest_path = install_dir / dest_name

    msg = f"Downloading official cloudflared binary ({platform.system()} {platform.machine()})..."
    if console:
        console.print(f"[dim]{msg}[/]")
    else:
        print(msg)

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "CanaryPDF-Installer/1.0 (Mozilla/5.0 compatible)"},
    )

    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read()

    if is_tgz:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            extracted = tar.extractfile("cloudflared")
            if not extracted:
                raise RuntimeError("Failed to extract cloudflared from archive")
            dest_path.write_bytes(extracted.read())
    else:
        dest_path.write_bytes(data)

    try:
        dest_path.chmod(0o755)
    except OSError:
        pass

    # Verify execution
    try:
        proc = subprocess.run([str(dest_path), "--version"], capture_output=True, text=True, check=True)
        version_line = proc.stdout.strip() or proc.stderr.strip()
        if console:
            console.print(f"[dim]Installed: {version_line}[/]")
    except Exception as exc:
        raise RuntimeError(f"Downloaded cloudflared failed validation: {exc}") from exc

    return str(dest_path)


def ensure_cloudflared(console=None) -> str:
    """Return path to existing cloudflared or auto-install and return it."""
    path = get_cloudflared_path()
    if path:
        return path
    return install_cloudflared(console=console)


class CloudflareTunnel:
    def __init__(self, port: int):
        self.port = port
        self.proc: Optional[subprocess.Popen] = None
        self.url: Optional[str] = None

    def start(self, console=None, timeout: float = 25.0) -> str:
        cmd = ensure_cloudflared(console=console)

        kwargs = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "bufsize": 1,
        }
        if platform.system().lower() == "windows" and hasattr(subprocess, "CREATE_NO_WINDOW"):
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

        self.proc = subprocess.Popen(
            [cmd, "tunnel", "--url", f"http://127.0.0.1:{self.port}"],
            **kwargs,
        )

        start_time = time.time()
        while time.time() - start_time < timeout:
            if self.proc.poll() is not None:
                raise RuntimeError("cloudflared tunnel process exited unexpectedly")
            line = self.proc.stdout.readline()
            if not line:
                time.sleep(0.1)
                continue
            match = _CLOUDFLARED_URL_RE.search(line)
            if match:
                self.url = match.group(0).rstrip("/")
                return self.url

        self.stop()
        raise TimeoutError("Timed out waiting for Cloudflare Tunnel public URL")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None
