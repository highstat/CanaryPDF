"""Network helpers: LAN IP detection and callback base-URL resolution."""
from __future__ import annotations

import socket
from typing import List, Optional
from urllib.parse import urlsplit


def detect_lan_ip() -> str:
    """Best-effort primary LAN IPv4 address.

    The UDP ``connect`` trick only consults the routing table - no packet is
    actually sent - so it works even with no internet connectivity.
    """
    for target in ("8.8.8.8", "1.1.1.1", "9.9.9.9"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(0.4)
                sock.connect((target, 53))
                ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        except OSError:
            continue
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except socket.gaierror:
        pass
    return "127.0.0.1"


def all_local_ipv4() -> List[str]:
    """Every IPv4 address this host answers on, primary LAN IP first."""
    ips: List[str] = []
    lan = detect_lan_ip()
    if lan not in ips:
        ips.append(lan)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except socket.gaierror:
        pass
    if "127.0.0.1" not in ips:
        ips.append("127.0.0.1")
    return ips


def normalize_base_url(url: str) -> str:
    trimmed = url.strip()
    if not trimmed:
        raise ValueError("callback base URL is empty")
    if "://" not in trimmed:
        trimmed = "http://" + trimmed
    try:
        parts = urlsplit(trimmed)
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid callback base URL: {exc}") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(
            "callback base URL must use http:// or https:// and include a host")
    if port is not None and not 0 < port < 65536:
        raise ValueError("callback base URL port must be between 1 and 65535")
    if parts.query or parts.fragment:
        raise ValueError("callback base URL cannot contain a query or fragment")
    return trimmed.rstrip("/")


def resolve_base_url(explicit: Optional[str], port: int) -> str:
    """User-supplied URL wins; otherwise auto-detect LAN IP + port."""
    if explicit:
        return normalize_base_url(explicit)
    if not 0 < port < 65536:
        raise ValueError("callback port must be between 1 and 65535")
    return f"http://{detect_lan_ip()}:{port}"
