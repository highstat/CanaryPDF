"""Live telemetry server: HTTP listener plus a rich terminal dashboard."""
from __future__ import annotations

import html
import json
import os
import re
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Deque, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlsplit

from rich import box
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import ENDPOINT_TO_PROFILE, PROFILES, PROFILE_ORDER, __version__
from .geoip import format_location, lookup_ip
from .netutil import detect_lan_ip

_GIF_PIXEL = (b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff"
              b"!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00"
              b"\x00\x02\x02D\x01\x00;")

# Ordered: specific preview bots and tools first, generic browsers last.
_UA_RULES: List[Tuple[str, str]] = [
    ("telegrambot", "Telegram bot (link preview)"),
    ("slack", "Slack bot (unfurl)"),
    ("whatsapp", "WhatsApp bot (preview)"),
    ("discordbot", "Discord bot (unfurl)"),
    ("twitterbot", "X / Twitter bot"),
    ("facebookexternalhit", "Facebook crawler"),
    ("skypeuripreview", "Skype URI preview"),
    ("googlebot", "Googlebot"),
    ("bingpreview", "Bing preview bot"),
    ("duckduckbot", "DuckDuckGo bot"),
    ("gitlab", "GitLab"),
    ("canarypdf-simulate", "CanaryPDF simulate"),
    ("python-requests", "Python requests"),
    ("urllib", "Python urllib"),
    ("httpx", "Python httpx"),
    ("aiohttp", "Python aiohttp"),
    ("pypdf", "pypdf parser"),
    ("pdfminer", "pdfminer parser"),
    ("curl", "curl"),
    ("wget", "wget"),
    ("acrobat", "Adobe Acrobat"),
    ("adobe", "Adobe reader"),
    ("evince", "Evince reader"),
    ("okhttp", "Android app (OkHttp)"),
]

_MOBILE_HINTS = ("mobile", "android", "iphone", "ipad")

_FILE_TOKEN_RE = re.compile(
    r"^canary_(?:tounicode|actualtext|link|autoopen|extstream)_([0-9a-f]{4,})$",
    re.IGNORECASE)


def classify_client(user_agent: str) -> str:
    low = user_agent.lower()
    for needle, label in _UA_RULES:
        if needle in low:
            return label
    if "mozilla" in low or "gecko" in low:
        engine = "Browser"
        for hint, name in (("edg/", "Edge"), ("chrome", "Chrome"),
                           ("firefox", "Firefox"), ("safari", "Safari")):
            if hint in low:
                engine = name
                break
        device = "mobile" if any(hint in low for hint in _MOBILE_HINTS) else "desktop"
        return f"{engine} ({device})"
    return "Unknown client"


def extract_client_ip(headers: Dict[str, str], fallback: str) -> str:
    cf_ip = headers.get("CF-Connecting-IP") or headers.get("cf-connecting-ip")
    if cf_ip and cf_ip.strip():
        return cf_ip.strip()
    real_ip = headers.get("X-Real-IP") or headers.get("x-real-ip")
    if real_ip and real_ip.strip():
        return real_ip.strip()
    xff = headers.get("X-Forwarded-For") or headers.get("x-forwarded-for")
    if xff and xff.strip():
        first = xff.split(",")[0].strip()
        if first:
            return first
    return fallback or "127.0.0.1"


def extract_country(headers: Dict[str, str]) -> str:
    return (headers.get("CF-IPCountry") or headers.get("cf-ipcountry") or "").upper().strip()


@dataclass
class HitEvent:
    ts: float
    kind: str
    token: str
    method: str
    src_ip: str
    client: str
    user_agent: str
    path: str
    query: Dict[str, str]
    headers: Dict[str, str]
    country: str = ""
    geo: Dict[str, Any] = field(default_factory=dict)
    telemetry: Dict[str, Any] = field(default_factory=dict)
    seq: int = 0
    flash_until: float = field(default=0.0)

    def display_kind(self) -> str:
        key = ENDPOINT_TO_PROFILE.get(self.kind)
        if key:
            return PROFILES[key]["display"]
        if self.kind == "download":
            return "File download"
        if self.kind == "index":
            return "Index page"
        if self.kind == "probe-404":
            return "Probe (404)"
        return self.kind

    def details(self) -> str:
        parts = [f"{key}={value}" for key, value in self.query.items()]
        for header in ("Range", "Accept-Language", "Referer"):
            value = self.headers.get(header) or self.headers.get(header.lower())
            if value:
                parts.append(f"{header}: {value[:48]}")
        return "  ".join(parts) if parts else "-"

    def ua_short(self) -> str:
        """First 60 characters of the User-Agent string."""
        return (self.user_agent or "-")[:60]


class CanaryServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, out_dir: Path, jsonl_path: Optional[Path]):
        super().__init__(address, handler)
        self.out_dir = out_dir
        self.jsonl_path = jsonl_path
        self.lock = threading.Lock()
        self.events: Deque[HitEvent] = deque(maxlen=400)
        self.telemetry_events: Deque[Dict[str, Any]] = deque(maxlen=200)
        self.telemetry_seq = 0
        self.stats: Counter = Counter()
        self.started = time.time()
        self.seq = 0

    def record(self, event: HitEvent) -> None:
        with self.lock:
            self.seq += 1
            event.seq = self.seq
            self.events.append(event)
            self.stats[event.kind] += 1
        if self.jsonl_path:
            self._append_jsonl(event)

    def record_telemetry(self, token: str, src_ip: str, telemetry: Dict[str, Any]) -> None:
        with self.lock:
            self.telemetry_seq += 1
            item = {
                "seq": self.telemetry_seq,
                "token": token,
                "src_ip": src_ip,
                "telemetry": telemetry,
                "ts": time.time(),
            }
            self.telemetry_events.append(item)
            for ev in reversed(self.events):
                if token and ev.token == token:
                    ev.telemetry.update(telemetry)
                    break
                elif not token and ev.src_ip == src_ip:
                    ev.telemetry.update(telemetry)
                    break
        if self.jsonl_path:
            record = {
                "type": "telemetry",
                "ts": round(time.time(), 3),
                "iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
                "token": token,
                "src_ip": src_ip,
                "telemetry": telemetry,
            }
            try:
                with open(self.jsonl_path, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            except OSError:
                pass

    def _append_jsonl(self, event: HitEvent) -> None:
        record = {
            "seq": event.seq,
            "ts": round(event.ts, 3),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(event.ts)),
            "kind": event.kind,
            "token": event.token,
            "method": event.method,
            "src_ip": event.src_ip,
            "country": event.country,
            "geo": event.geo,
            "telemetry": event.telemetry,
            "client": event.client,
            "user_agent": event.user_agent,
            "path": event.path,
            "query": event.query,
            "headers": event.headers,
        }
        try:
            with open(self.jsonl_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass


_INDEX_CSS = """
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
background:#0a0a0a;color:#d4d4d4;margin:0;padding:28px;line-height:1.55}
h1{font-size:20px;font-weight:600;margin:0 0 4px;color:#ffffff} p{color:#888888;margin:4px 0 18px}
ul{list-style:none;padding:0;max-width:760px}
li{background:#141414;border:1px solid #262626;border-radius:6px;padding:12px 16px;margin:8px 0}
a{color:#ffffff;text-decoration:none;font-weight:600} a:hover{text-decoration:underline}
.sz{color:#666666;font-size:12px;margin-left:8px}
.note{color:#666666;font-size:13px;margin-top:22px;max-width:760px}
code{background:#1f1f1f;padding:2px 6px;border-radius:4px;font-size:12px;color:#d4d4d4}
"""


def _index_html(server: "CanaryServer") -> str:
    files = sorted(server.out_dir.glob("*.pdf")) if server.out_dir.is_dir() else []
    items = "\n".join(
        f'<li><a href="/files/{html.escape(f.name)}">{html.escape(f.name)}</a>'
        f'<span class="sz">{f.stat().st_size / 1024:.0f} KB</span></li>'
        for f in files
    ) or ("<li><span class='sz'>No PDFs yet - run canarypdf build in another "
          "terminal.</span></li>")
    lan = html.escape(detect_lan_ip())
    port = server.server_address[1]
    return f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CanaryPDF listener</title><style>{_INDEX_CSS}</style></head><body>
<h1>CanaryPDF listener</h1>
<p>Open a test PDF on this device, or from your phone on the same Wi-Fi at
<code>http://{lan}:{port}/files/</code></p>
<ul>{items}</ul>
<p class="note">Manual callback probe:
<code>curl http://{lan}:{port}/hit/tounicode?id=manual-test</code><br>
Every request to <code>/hit/&lt;profile&gt;</code> is logged live in the
listener terminal.</p>
</body></html>"""


def stealth_blank_page(kind: str, token: str) -> bytes:
    clean_token = html.escape((token or "").strip())
    clean_kind = html.escape((kind or "").strip())
    page = (
        '<!doctype html><html><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<!-- CanaryPDF Telemetry Probe -->'
        '<title></title>'
        '<style>html,body{background:#fff;margin:0;padding:0;width:100%;height:100%;overflow:hidden;}</style>'
        '</head><body><script>'
        '(function(){try{'
        'var d={'
        f'token:"{clean_token}",kind:"{clean_kind}",'
        'client_time:new Date().toISOString(),'
        'tz:Intl.DateTimeFormat().resolvedOptions().timeZone||"",'
        'tz_offset:new Date().getTimezoneOffset(),'
        'languages:(navigator.languages&&navigator.languages.length)?Array.from(navigator.languages):[navigator.language||""],'
        'screen:screen.width+"x"+screen.height,'
        'dpr:window.devicePixelRatio||1,'
        'physical_screen:Math.round(screen.width*(window.devicePixelRatio||1))+"x"+Math.round(screen.height*(window.devicePixelRatio||1)),'
        'viewport:window.innerWidth+"x"+window.innerHeight,'
        'orientation:(screen.orientation&&screen.orientation.type)||"portrait",'
        'cores:navigator.hardwareConcurrency||null,'
        'ram_gb:navigator.deviceMemory||null,'
        'touch_points:navigator.maxTouchPoints||0,'
        'platform:navigator.platform||""'
        '};'
        'try{'
        'var c=document.createElement("canvas");'
        'var gl=c.getContext("webgl")||c.getContext("experimental-webgl");'
        'if(gl){'
        'var dbg=gl.getExtension("WEBGL_debug_renderer_info");'
        'if(dbg){'
        'd.gpu_vendor=gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL)||"";'
        'd.gpu_renderer=gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)||"";'
        '}'
        '}'
        '}catch(e){}'
        'var conn=navigator.connection||navigator.mozConnection||navigator.webkitConnection;'
        'if(conn){'
        'd.net_type=conn.effectiveType||"";'
        'd.downlink=conn.downlink||null;'
        'd.rtt=conn.rtt||null;'
        'd.save_data=conn.saveData||false;'
        '}'
        'function send(p){'
        'var b=new Blob([JSON.stringify(p)],{type:"application/json"});'
        'if(navigator.sendBeacon){navigator.sendBeacon("/api/telemetry",b);}'
        'else{fetch("/api/telemetry",{method:"POST",body:b,keepalive:true}).catch(function(){});}'
        '}'
        'if(navigator.getBattery){'
        'navigator.getBattery().then(function(b){'
        'd.battery={level:Math.round(b.level*100)+"%",charging:b.charging};'
        'send(d);'
        '}).catch(function(){send(d);});'
        '}else{send(d);}'
        '}catch(err){}'
        '})();'
        '</script></body></html>'
    )
    return page.encode("utf-8")


class CanaryHandler(BaseHTTPRequestHandler):
    server: "CanaryServer"
    protocol_version = "HTTP/1.1"
    server_version = f"CanaryPDF/{__version__}"

    def do_GET(self) -> None:  # noqa: N802
        self._route()

    def do_HEAD(self) -> None:  # noqa: N802
        self._route()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        split = urlsplit(self.path)
        path = unquote(split.path)
        if path == "/api/telemetry":
            try:
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(min(length, 65536)) if length > 0 else b""
                payload = json.loads(body.decode("utf-8", errors="replace"))
            except Exception:
                payload = {}
            headers_dict = dict(self.headers.items())
            src_ip = extract_client_ip(headers_dict, self.client_address[0])
            token = payload.get("token", "")
            self.server.record_telemetry(token, src_ip, payload)
            self._send(204, b"")
            return
        self._send(404, b"not found\n")

    def log_message(self, *args) -> None:  # the dashboard does the logging
        pass

    def _send(self, status: int, body: bytes,
              ctype: str = "text/plain; charset=utf-8",
              extra: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _event(self, kind: str, token: str, query: Dict[str, str]) -> None:
        now = time.time()
        headers_dict = dict(self.headers.items())
        src_ip = extract_client_ip(headers_dict, self.client_address[0])
        country = extract_country(headers_dict)
        geo = lookup_ip(src_ip, headers_dict)
        if geo.get("country_code"):
            country = geo["country_code"]
        self.server.record(HitEvent(
            ts=now,
            kind=kind,
            token=token,
            method=self.command,
            src_ip=src_ip,
            client=classify_client(self.headers.get("User-Agent", "")),
            user_agent=self.headers.get("User-Agent", ""),
            path=self.path,
            query=query,
            headers=headers_dict,
            country=country,
            geo=geo,
            flash_until=now + 3.0,
        ))

    def _route(self) -> None:
        try:
            self._dispatch()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # keep the server alive no matter what
            try:
                self._send(500, f"listener error: {exc}\n".encode())
            except Exception:
                pass

    def _dispatch(self) -> None:
        split = urlsplit(self.path)
        path = unquote(split.path)
        query = dict(parse_qsl(split.query))

        if path in ("/favicon.ico", "/robots.txt", "/apple-touch-icon.png",
                    "/apple-touch-icon-precomposed.png"):
            self._send(204, b"")
            return

        if path.startswith("/hit/"):
            kind = path[len("/hit/"):].strip("/") or "unknown"
            token = query.get("id", "")
            if query.get("img") or kind == "extstream":
                self._send(200, _GIF_PIXEL, "image/gif")
            else:
                self._send(200, stealth_blank_page(kind, token), "text/html; charset=utf-8")
            self._event(kind, token, query)
            return

        if path in ("/", "/index.html"):
            self._send(200, _index_html(self.server).encode("utf-8"),
                       "text/html; charset=utf-8")
            self._event("index", "", query)
            return

        if path == "/files" or path.startswith("/files/"):
            self._serve_file(path)
            return

        self._send(404, b"not found\n")
        self._event("probe-404", "", query)

    def _serve_file(self, path: str) -> None:
        rel = path[len("/files/"):].lstrip("/")
        root = self.server.out_dir.resolve()
        if not rel:
            self._send(200, _index_html(self.server).encode("utf-8"),
                       "text/html; charset=utf-8")
            self._event("index", "", {})
            return
        target = (root / rel).resolve()
        try:
            inside = target.is_relative_to(root)
        except AttributeError:  # Python < 3.9
            inside = str(target).startswith(str(root) + os.sep)
        if not inside or not target.is_file():
            self._send(404, b"file not found\n")
            self._event("probe-404", "", {})
            return
        self._send(200, target.read_bytes(), "application/pdf",
                   {"Content-Disposition": f'inline; filename="{target.name}"'})
        match = _FILE_TOKEN_RE.match(target.stem)
        token = match.group(1) if match else ""
        self._event("download", token, {"file": target.name})


def _header_panel(server: "CanaryServer", port: int, lan_ip: str,
                  jsonl: Optional[Path]) -> Panel:
    with server.lock:
        total = sum(server.stats.values())
    uptime = time.strftime("%H:%M:%S", time.gmtime(time.time() - server.started))
    lines = Text()
    lines.append("Local  ", style="dim")
    lines.append(f"http://127.0.0.1:{port}", style="white")
    lines.append("\nLAN    ", style="dim")
    lines.append(f"http://{lan_ip}:{port}/files/", style="bold white")
    lines.append("   (same network)\n", style="dim")
    lines.append("Files  ", style="dim")
    lines.append(str(server.out_dir.resolve()), style="white")
    lines.append("\nLog    ", style="dim")
    lines.append(str(jsonl) if jsonl else "-", style="white")
    lines.append("\nHits   ", style="dim")
    lines.append(f"{total} total", style="bold white")
    lines.append(f"  uptime {uptime}", style="dim")
    return Panel(lines, title=f"CanaryPDF Listener v{__version__}",
                 border_style="bright_black", title_align="left")


def _stats_line(server: "CanaryServer") -> Text:
    with server.lock:
        counts = dict(server.stats)
    known = set(ENDPOINT_TO_PROFILE) | {"download"}
    other = sum(n for kind, n in counts.items() if kind not in known)
    text = Text()
    for key in PROFILE_ORDER:
        meta = PROFILES[key]
        count = counts.get(meta["endpoint"], 0)
        text.append(f"{meta['display']} ")
        text.append(str(count), style="bold white" if count else "dim")
        text.append("   ", style="dim")
    text.append("downloads ")
    text.append(str(counts.get("download", 0)),
                style="bold white" if counts.get("download") else "dim")
    text.append("   other ")
    text.append(str(other), style="bold white" if other else "dim")
    return text


def format_visitor_dossier(event: HitEvent) -> str:
    iso = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(event.ts))
    geo = event.geo or {}
    ip_info_url = f"https://ipinfo.io/{event.src_ip}"

    lines = [
        f"[dim]Trigger:[/]       [bold white]{event.display_kind()}[/] [dim](token={event.token or '-'}{' / ' + event.method})[/]",
        f"[dim]Server Time:[/]   [white]{iso}[/]",
        "",
        "[bold white]── NETWORK & GEOLOCATION ─────────────────────────────────────[/]",
        f"[dim]Visitor IP:[/]    [bold white]{event.src_ip}[/]  [dim]->[/] [link={ip_info_url}]{ip_info_url}[/link]",
    ]

    loc = format_location(geo)
    if loc and loc != "Unknown Location":
        cc = f" ({geo.get('country_code')})" if geo.get("country_code") else ""
        lines.append(f"[dim]Location:[/]      [white]{loc}{cc}[/]")

    if geo.get("lat") and geo.get("lon"):
        maps_link = geo.get("maps_url") or f"https://www.google.com/maps?q={geo['lat']},{geo['lon']}"
        lines.append(f"[dim]Coordinates:[/]   [white]{geo['lat']}, {geo['lon']}[/]  -> [link={maps_link}]{maps_link}[/link]")

    if geo.get("local_time"):
        lines.append(f"[dim]Target Time:[/]   [bold white]{geo['local_time']}[/]")
    elif geo.get("timezone"):
        lines.append(f"[dim]Timezone:[/]      [white]{geo['timezone']}[/]")

    isp_parts = []
    if geo.get("isp"):
        isp_parts.append(geo["isp"])
    if geo.get("as_number"):
        isp_parts.append(geo["as_number"])
    if isp_parts:
        lines.append(f"[dim]ISP / ASN:[/]     [white]{' / '.join(isp_parts)}[/]")

    if geo.get("connection_type"):
        lines.append(f"[dim]Connection:[/]    [white]{geo['connection_type']}[/]")

    lines.append("")
    lines.append("[bold white]── CLIENT & BROWSER ──────────────────────────────────────────[/]")
    lines.append(f"[dim]Client App:[/]    [white]{event.client}[/]")
    lines.append(f"[dim]User-Agent:[/]    [dim]{event.user_agent[:120]}[/]")

    accept_lang = event.headers.get("Accept-Language") or event.headers.get("accept-language") or ""
    if accept_lang:
        lines.append(f"[dim]Languages:[/]     [white]{accept_lang[:60]}[/]")

    t = event.telemetry
    if t:
        lines.append("")
        lines.append("[bold white]── DEVICE HARDWARE & TELEMETRY ───────────────────────────────[/]")
        if t.get("screen"):
            dpr_str = f" @ {t.get('dpr')}x DPR" if t.get("dpr") else ""
            phys_str = f" (Physical: {t.get('physical_screen')})" if t.get("physical_screen") else ""
            lines.append(f"[dim]Screen:[/]        [white]{t.get('screen')}{dpr_str}{phys_str}[/]")
        if t.get("viewport"):
            orient = f" ({t.get('orientation')})" if t.get("orientation") else ""
            lines.append(f"[dim]Viewport:[/]      [white]{t.get('viewport')}{orient}[/]")

        hw_parts = []
        if t.get("cores"):
            hw_parts.append(f"{t.get('cores')} CPU cores")
        if t.get("ram_gb"):
            hw_parts.append(f"{t.get('ram_gb')} GB RAM")
        if t.get("touch_points") is not None:
            hw_parts.append(f"Touch points: {t.get('touch_points')}")
        if hw_parts:
            lines.append(f"[dim]Hardware:[/]      [white]{', '.join(hw_parts)}[/]")

        if t.get("gpu_renderer"):
            vendor = f" ({t.get('gpu_vendor')})" if t.get("gpu_vendor") else ""
            lines.append(f"[dim]GPU / Video:[/]   [bold white]{t.get('gpu_renderer')}{vendor}[/]")

        if t.get("battery"):
            bat = t["battery"]
            chg = "charging" if bat.get("charging") else "discharging"
            lines.append(f"[dim]Battery:[/]       [white]{bat.get('level')} ({chg})[/]")

        if t.get("net_type"):
            net_detail = f" (rtt: {t.get('rtt')}ms, downlink: ~{t.get('downlink')} Mbps)" if t.get("rtt") else ""
            lines.append(f"[dim]Network:[/]       [white]{t.get('net_type')}{net_detail}[/]")
    else:
        if any(h in event.client.lower() for h in ("bot", "crawler", "python", "curl", "wget", "reader")):
            lines.append("[dim]Device Probe:[/]  [dim](Non-browser client / reader - no JavaScript)[/]")
        else:
            lines.append("[dim]Device Probe:[/]  [dim]Awaiting silent browser beacon...[/]")

    return "\n".join(lines)


def format_telemetry_dossier(token: str, ip: str, t: Dict[str, Any]) -> str:
    lines = [
        f"[dim]Token / Source:[/] [bold white]{token or '-'}[/]  [dim](Visitor IP: {ip})[/]",
    ]
    if t.get("client_time"):
        tz_info = f" (TZ: {t.get('tz')})" if t.get("tz") else ""
        lines.append(f"[dim]Device Clock:[/]   [bold white]{t.get('client_time')}[/][dim]{tz_info}[/]")

    if t.get("screen"):
        dpr_str = f" @ {t.get('dpr')}x DPR" if t.get("dpr") else ""
        phys_str = f" (Physical: {t.get('physical_screen')})" if t.get("physical_screen") else ""
        lines.append(f"[dim]Screen Size:[/]    [white]{t.get('screen')}{dpr_str}{phys_str}[/]")

    if t.get("viewport"):
        orient = f" ({t.get('orientation')})" if t.get("orientation") else ""
        lines.append(f"[dim]Viewport:[/]       [white]{t.get('viewport')}{orient}[/]")

    hw_parts = []
    if t.get("cores"):
        hw_parts.append(f"{t.get('cores')} CPU cores")
    if t.get("ram_gb"):
        hw_parts.append(f"{t.get('ram_gb')} GB RAM")
    if t.get("touch_points") is not None:
        hw_parts.append(f"Touch points: {t.get('touch_points')}")
    if hw_parts:
        lines.append(f"[dim]Architecture:[/]   [white]{', '.join(hw_parts)}[/]")

    if t.get("gpu_renderer"):
        vendor = f" ({t.get('gpu_vendor')})" if t.get("gpu_vendor") else ""
        lines.append(f"[dim]GPU / Video:[/]    [bold white]{t.get('gpu_renderer')}{vendor}[/]")

    if t.get("battery"):
        bat = t["battery"]
        chg = "charging" if bat.get("charging") else "discharging"
        lines.append(f"[dim]Battery:[/]        [white]{bat.get('level')} ({chg})[/]")

    if t.get("languages"):
        langs = t["languages"] if isinstance(t["languages"], list) else [str(t["languages"])]
        lines.append(f"[dim]Languages:[/]      [white]{', '.join(langs)}[/]")

    if t.get("net_type"):
        net_detail = f" (rtt: {t.get('rtt')}ms, downlink: ~{t.get('downlink')} Mbps)" if t.get("rtt") else ""
        lines.append(f"[dim]Network:[/]        [white]{t.get('net_type')}{net_detail}[/]")

    return "\n".join(lines)


def _hits_table(server: "CanaryServer") -> Table:
    table = Table(box=box.SIMPLE_HEAVY, expand=True, padding=(0, 1))
    table.add_column("time UTC", width=8)
    table.add_column("trigger", width=16)
    table.add_column("token", width=9)
    table.add_column("source / location", width=22)
    table.add_column("client / device", ratio=2, overflow="ellipsis")
    table.add_column("network / isp", ratio=2, overflow="ellipsis")
    with server.lock:
        events = list(server.events)
    now = time.time()
    rows = list(reversed(events))[:20]
    for event in rows:
        style = "bold white" if event.flash_until > now else ""
        ip_info_url = f"https://ipinfo.io/{event.src_ip}"
        ip_text = Text(event.src_ip, style=f"link {ip_info_url}")
        geo = event.geo or {}
        loc_str = format_location(geo)
        if loc_str and loc_str != "Unknown Location":
            ip_text.append(f"\n{loc_str[:20]}", style="dim")
        elif event.country:
            ip_text.append(f" {event.country}", style="dim")

        client_summary = event.client
        t = event.telemetry or {}
        if t.get("gpu_renderer"):
            client_summary += f" [{t['gpu_renderer'][:20]}]"
        elif t.get("cores"):
            client_summary += f" [{t['cores']}C/{t.get('ram_gb', '-')}G]"

        net_summary = geo.get("isp") or "-"
        if geo.get("connection_type") and geo.get("connection_type") != "Unknown":
            net_summary += f" ({geo['connection_type'][:14]})"

        table.add_row(
            time.strftime("%H:%M:%S", time.gmtime(event.ts)),
            event.display_kind(),
            event.token or "-",
            ip_text,
            Text(client_summary, overflow="ellipsis"),
            Text(net_summary, overflow="ellipsis"),
            style=style,
        )
    if not rows:
        table.add_row("--:--:--", "waiting for callbacks...",
                      "-", "-", "-", "-")
    return table


def _render(server: "CanaryServer", port: int, lan_ip: str,
            jsonl: Optional[Path]) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="head", size=8),
        Layout(name="stats", size=3),
        Layout(name="hits", minimum_size=8),
    )
    layout["head"].update(_header_panel(server, port, lan_ip, jsonl))
    layout["stats"].update(_stats_line(server))
    layout["hits"].update(Panel(_hits_table(server), title="Live callback telemetry",
                                border_style="bright_black", title_align="left"))
    return layout


def _one_line_event(event: HitEvent) -> Text:
    text = Text()
    text.append(time.strftime("%H:%M:%S", time.localtime(event.ts)) + "  ", style="dim")
    text.append(event.display_kind(), style="bold white")
    if event.token:
        text.append(f"  token={event.token}", style="white")
    text.append(f"  from {event.src_ip}", style="white")
    text.append(f"  {event.client}", style="dim")
    details = event.details()
    if details != "-":
        text.append(f"  [{details}]", style="dim")
    return text


def _run_live_ui(server: "CanaryServer", port: int, lan_ip: str,
                 jsonl: Optional[Path], console: Console, bell: bool) -> None:
    with Live(_render(server, port, lan_ip, jsonl), console=console,
              refresh_per_second=2) as live:
        last_seq = 0
        while True:
            time.sleep(0.4)
            live.update(_render(server, port, lan_ip, jsonl))
            with server.lock:
                seq = server.seq
            if bell and seq > last_seq:
                console.bell()
            last_seq = seq


def _run_plain_log(server: "CanaryServer", console: Console, bell: bool) -> None:
    last_seq = 0
    last_telemetry_seq = 0
    while True:
        time.sleep(0.25)
        with server.lock:
            events = list(server.events)
            telemetry_items = list(server.telemetry_events)
        for event in events:
            if event.seq <= last_seq:
                continue
            last_seq = event.seq
            if event.kind in ("probe-404", "index"):
                continue
            dossier_content = format_visitor_dossier(event)
            console.print(Panel(dossier_content, title="CALLBACK HIT: VISITOR DOSSIER",
                                border_style="bright_black", title_align="left"))
            if bell:
                console.bell()

        for t_item in telemetry_items:
            if t_item["seq"] <= last_telemetry_seq:
                continue
            last_telemetry_seq = t_item["seq"]
            dossier_telemetry = format_telemetry_dossier(
                t_item.get("token", ""),
                t_item.get("src_ip", ""),
                t_item.get("telemetry", {})
            )
            console.print(Panel(dossier_telemetry, title="DEVICE HARDWARE TELEMETRY",
                                border_style="bright_black", title_align="left"))
            if bell:
                console.bell()


def serve(bind: str, port: int, out_dir: str, jsonl_path: Optional[str],
          use_ui: bool = True, bell: bool = False,
          console: Optional[Console] = None) -> None:
    console = console or Console()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    jsonl = Path(jsonl_path) if jsonl_path else None
    if jsonl:
        jsonl.parent.mkdir(parents=True, exist_ok=True)

    try:
        server = CanaryServer((bind, port), CanaryHandler, out, jsonl)
    except OSError as exc:
        console.print(f"[dim]cannot bind {bind}:{port} - {exc}[/]")
        raise SystemExit(1)

    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2},
                     daemon=True).start()
    lan_ip = detect_lan_ip()
    console.print(_header_panel(server, port, lan_ip, jsonl))
    console.print(_stats_line(server))
    console.print("[dim]Ctrl+C to stop.[/]\n")

    try:
        if use_ui and console.is_terminal:
            _run_live_ui(server, port, lan_ip, jsonl, console, bell)
        else:
            _run_plain_log(server, console, bell)
    except KeyboardInterrupt:
        pass
    finally:
        console.print("\n[dim]shutting down listener...[/]")
        server.shutdown()
        with server.lock:
            totals = dict(server.stats)
        if totals:
            summary = Text()
            for key in PROFILE_ORDER:
                meta = PROFILES[key]
                count = totals.get(meta["endpoint"], 0)
                summary.append(f"{meta['display']}={count} ",
                               style="bold white" if count else "dim")
            console.print(Text("session totals:  ", style="dim") + summary)
