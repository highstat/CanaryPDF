"""Fire test: extract URLs from a PDF and hit them against the listener.

fire_and_display() is also called by the build pipeline when --fire is given,
so the builder can confirm end-to-end callback delivery inline without
requiring a separate simulate invocation.
"""
from __future__ import annotations

import re
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import urlsplit

import pikepdf
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .netutil import all_local_ipv4
from .verifier import extract_views, find_urls

SIMULATE_UA = f"CanaryPDF-Simulate/{__version__} (self-test)"

_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


_URL_BYTES_RE = re.compile(rb"https?://[^\s<>\"'`\\)\]]+", re.IGNORECASE)
# Matches PDF hex strings: <68656c6c6f...>
_PDF_HEX_RE = re.compile(rb"<([0-9A-Fa-f]{2})+>")


def _decode_pdf_hex(hex_bytes: bytes) -> str:
    """Decode a raw PDF hex-string token (without angle brackets) to a string."""
    try:
        return bytes.fromhex(hex_bytes.decode("ascii")).decode("ascii", "replace")
    except Exception:
        return ""


def structural_urls(path: str) -> List[str]:
    """Every /URI value found in the parsed object graph AND in decompressed
    object-stream bytes.

    Three-pass strategy:
    1. Walk the parsed pikepdf object tree for direct /URI values.
    2. Regex-scan decompressed stream bytes for plain-text URLs.
    3. Regex-scan decompressed stream bytes for PDF hex-string tokens
       (``<HEXHEX...>``) and test whether they decode to a URL. Profile 3
       writes its action as a hex string inside a hand-built FlateDecode
       ObjStm, so a raw or plain-text scan cannot see it.
    """
    urls: List[str] = []
    seen_urls: set = set()

    def _add(value: str) -> None:
        value = value.strip().rstrip(".,;")
        if value and value not in seen_urls and value.lower().startswith("http"):
            seen_urls.add(value)
            urls.append(value)

    with pikepdf.open(path) as pdf:
        # Pass 1: walk the whole object graph. /OpenAction and page /AA
        # actions are often direct dictionaries, so iterating top-level
        # objects alone is not enough.
        walked = set()

        def walk(obj) -> None:
            if obj is None:
                return
            marker = obj.objgen if getattr(obj, "is_indirect", False) else id(obj)
            if marker in walked:
                return
            walked.add(marker)
            if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
                for key, value in obj.items():
                    if str(key) == "/URI":
                        _add(str(value))
                    elif str(key) == "/F" and str(obj.get("/FS", "")) == "/URL":
                        _add(str(value))
                    elif str(key) == "/FS" and str(value) == "/URL" and "/F" in obj:
                        _add(str(obj["/F"]))
                    elif isinstance(value, (pikepdf.Dictionary,
                                            pikepdf.Stream,
                                            pikepdf.Array)):
                        walk(value)
            elif isinstance(obj, pikepdf.Array):
                for value in obj:
                    walk(value)

        walk(pdf.Root)
        for top in pdf.objects:
            walk(top)

        # Passes 2 and 3: scan every decompressed stream.
        for obj in pdf.objects:
            try:
                if not isinstance(obj, pikepdf.Stream):
                    continue
                raw = obj.read_bytes()
                # Pass 2: plain-text URLs.
                for match in _URL_BYTES_RE.finditer(raw):
                    _add(match.group(0).decode("ascii", "replace"))
                # Pass 3: PDF hex-encoded tokens.
                for match in _PDF_HEX_RE.finditer(raw):
                    token = match.group(0)[1:-1]  # strip < >
                    decoded = _decode_pdf_hex(token)
                    if decoded.lower().startswith("http"):
                        _add(decoded)
            except Exception:
                continue

    return urls


def fire_url(url: str, timeout: float) -> Tuple[bool, str, Dict[str, str]]:
    """Send a GET request to url.

    Returns a three-tuple: (success, human-readable message, response headers).
    The response-headers dict is empty on network failure.
    """
    start = time.perf_counter()
    request = urllib.request.Request(url, headers={"User-Agent": SIMULATE_UA})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(128).decode("utf-8", "replace").strip()
            elapsed = (time.perf_counter() - start) * 1000
            resp_headers = dict(response.headers.items())
            return (True,
                    f"HTTP {response.status} in {elapsed:.0f} ms  {body[:64]!r}",
                    resp_headers)
    except Exception as exc:
        elapsed = (time.perf_counter() - start) * 1000
        return False, f"{type(exc).__name__}: {exc} (after {elapsed:.0f} ms)", {}


def _host_allowed(url: str, any_host: bool) -> bool:
    if any_host:
        return True
    host = (urlsplit(url).hostname or "").lower()
    return host in _LOCAL_HOSTS or host in all_local_ipv4()


def _collect_urls(path: str) -> Dict[str, str]:
    """url -> first origin that revealed it."""
    found: Dict[str, str] = {}
    views = extract_views(path)
    for engine, text in views.items():
        for url in find_urls(text):
            found.setdefault(url, f"text extraction ({engine})")
    for url in structural_urls(path):
        found.setdefault(url, "structure (/URI object, incl. ObjStm/hex)")
    return found


def _print_fire_result(url: str, ok: bool, message: str,
                       resp_headers: Dict[str, str], console: Console) -> None:
    """Render a styled result panel for one fired callback."""
    status_style = "bold white" if ok else "dim"
    status_label = "HIT CONFIRMED" if ok else "FIRE FAILED"

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", justify="right")
    grid.add_column()

    grid.add_row("target", Text(url, style="white"))
    grid.add_row("outcome", Text(status_label, style=status_style))
    grid.add_row("detail", Text(message, style="white" if ok else "dim"))

    if resp_headers:
        interesting = {
            k: v for k, v in resp_headers.items()
            if k.lower() in (
                "server", "content-type", "cache-control",
                "x-powered-by", "access-control-allow-origin",
            )
        }
        if interesting:
            hdr_text = "  ".join(f"{k}: {v}" for k, v in interesting.items())
            grid.add_row("response hdrs", Text(hdr_text[:120], style="dim"))

    console.print(Panel(
        grid,
        title=f"[{status_style}]{status_label}[/]",
        border_style="bright_black",
        title_align="left",
    ))


def fire_and_display(urls_with_origin: Dict[str, str], console: Console,
                     any_host: bool = False, timeout: float = 5.0) -> int:
    """Fire every URL; render a result card per request in the terminal.

    Returns the count of successfully fired requests.
    Skipped (foreign-host) URLs are noted but not counted.
    """
    if not urls_with_origin:
        console.print("[dim]No callback URLs discovered - nothing to fire.[/]")
        return 0

    fired = 0
    for url, origin in urls_with_origin.items():
        if not _host_allowed(url, any_host):
            console.print(
                f"[dim]skipped (foreign host - use --any-host to override):[/] {url}")
            continue
        note = Text()
        note.append("origin  ", style="dim")
        note.append(origin, style="white")
        console.print(note)
        ok, message, resp_headers = fire_url(url, timeout)
        _print_fire_result(url, ok, message, resp_headers, console)
        if ok:
            fired += 1
    return fired


def simulate(path: str, console: Console, *, any_host: bool = False,
             fire: bool = True, timeout: float = 5.0) -> int:
    if not Path(path).is_file():
        console.print(f"[dim]no such file:[/] {path}")
        return 2

    views = extract_views(path)
    for engine, text in views.items():
        trimmed = " ".join(text.split()) or "<empty>"
        console.print(Panel(trimmed[:400], title=f"{engine} extracts",
                            border_style="bright_black", title_align="left"))
    console.print()

    found = _collect_urls(path)
    if not found:
        console.print(
            "[dim]No URLs discovered.[/] This PDF's extraction layer did not "
            "reveal its callback. Profile behavior varies by extractor: "
            "/ActualText (profile 2) is honored by some tools and ignored by "
            "others; profile 3 hides its URL in structure, not text.")
        return 0

    table = Table(title="Discovered callback URLs", box=box.SIMPLE_HEAD)
    table.add_column("url", style="white", overflow="fold")
    table.add_column("revealed by", style="dim")
    for url, origin in found.items():
        table.add_row(url, origin)
    console.print(table)
    console.print()

    if not fire:
        console.print("[dim]--no-fire given: URLs shown only, nothing sent.[/]")
        return 0

    fired = fire_and_display(found, console, any_host=any_host, timeout=timeout)
    if fired:
        console.print(
            f"\n[green]{fired} callback(s) fired.[/] Switch to the listener "
            "terminal and watch the telemetry table flash.")
    return 0
