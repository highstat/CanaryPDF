"""Browser build console for CanaryPDF.

The web UI is intentionally small: it renders a form, builds the selected PDF
profiles, and reports extraction and structural verification for each artifact.
It does not fire callbacks. Use the listener and the PDFs themselves for that.
"""
from __future__ import annotations

import logging
import re
import sys
import threading
import time
import webbrowser
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit


class _QuietPollingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        return not ("/api/hits" in msg or "/static/" in msg or "/favicon.ico" in msg)


logging.getLogger("werkzeug").addFilter(_QuietPollingFilter())

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    render_template,
    request,
    send_from_directory,
)
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from werkzeug.serving import make_server

from . import (
    CANARY_ASCII_LOGO,
    DEFAULT_PORT,
    DEFAULT_VISIBLE_TEXT,
    DEFAULT_WEB_PORT,
    ENDPOINT_TO_PROFILE,
    PDF_CANARY_METHODS,
    PROFILE_ORDER,
    PROFILES,
    __version__,
)
from .builder import BuildResult, build_profile
from .geoip import format_location, lookup_ip
from .listener import (
    HitEvent,
    _GIF_PIXEL,
    classify_client,
    extract_client_ip,
    extract_country,
    format_telemetry_dossier,
    format_visitor_dossier,
    stealth_blank_page,
)
from .netutil import detect_lan_ip, normalize_base_url
from .verifier import REPORT_TAGS, extract_views, scan_tags, trim_text

MAX_VISIBLE_TEXT = 160
MAX_REQUEST_BYTES = 64 * 1024


_PROFILE_COPY: Dict[str, Dict[str, str]] = {
    "tounicode": {
        "summary": ("A hidden /ToUnicode CMap rewrites copied text. "
                    "Needs an embedded TrueType font."),
        "tag": "copy / paste",
    },
    "actualtext": {
        "summary": ("Marked-content /ActualText overrides the text layer "
                    "for tools that honor it."),
        "tag": "extraction",
    },
    "link": {
        "summary": ("A transparent full-page /Link hides inside a "
                    "Flate-compressed /ObjStm."),
        "tag": "click / tap",
    },
    "autoopen": {
        "summary": ("Loud /OpenAction and page /AA actions fire when a "
                    "viewer allows URI actions."),
        "tag": "open control",
    },
    "extstream": {
        "summary": ("External image stream /XObject with /FS /URL filespec "
                    "resolved on page render."),
        "tag": "remote stream",
    },
}

_FILE_RE = re.compile(
    r"canary_(?:tounicode|actualtext|link|autoopen|extstream)_[0-9a-f]{8}\.pdf")


def _profile_rows() -> List[Dict[str, str]]:
    rows = []
    for key in PROFILE_ORDER:
        meta = PROFILES[key]
        copy = _PROFILE_COPY[key]
        rows.append({
            "key": key,
            "display": meta["display"],
            "summary": copy["summary"],
            "tag": copy["tag"],
        })
    return rows


def _build_note(profile: str, honored: List[str]) -> str:
    if profile == "tounicode":
        return ("Extracted text is the callback URL. Copy the highlighted "
                "token to test the clipboard or a parser.")
    if profile == "actualtext":
        if honored:
            return "Honored by: " + ", ".join(honored) + "."
        return ("The installed extractors ignore /ActualText. The callback "
                "is still present in the marked-content stream.")
    if profile == "link":
        return ("The callback lives in a compressed /ObjStm link annotation. "
                "Click or tap anywhere on the page.")
    return ("A viewer may run /OpenAction or the page /AA action on open. "
            "Many viewers block URI actions.")


def _result_payload(result: BuildResult) -> Dict[str, Any]:
    tags = scan_tags(result.path)
    tag_rows = [
        {
            "tag": tag,
            "raw": tags[tag]["raw"],
            "parsed": tags[tag]["deep"],
            "structure": tags[tag]["structure"],
        }
        for tag in REPORT_TAGS
    ]

    views = extract_views(result.path)
    extraction: List[Dict[str, str]] = []
    honored: List[str] = []
    for engine, text in views.items():
        if result.url in text.replace("\n", ""):
            state = "url"
            detail = "callback URL visible"
            honored.append(engine)
        elif text.startswith("<extraction unavailable"):
            state = "unavailable"
            detail = trim_text(text, MAX_VISIBLE_TEXT)
        else:
            state = "text"
            detail = trim_text(text, MAX_VISIBLE_TEXT) or "<empty>"
        extraction.append({"engine": engine, "state": state, "detail": detail})

    return {
        "profile": result.profile,
        "display": result.display,
        "file": Path(result.path).name,
        "download_url": f"/files/{Path(result.path).name}",
        "callback_url": result.url,
        "token": result.token,
        "tags": tag_rows,
        "extraction": extraction,
        "note": _build_note(result.profile, honored),
    }


def create_app(out_dir: str, default_url: str,
               default_text: str = DEFAULT_VISIBLE_TEXT,
               font_path: Optional[str] = None) -> Flask:
    """Create the Flask application.

    ``out_dir`` is the only directory served by /files/. Callers should start
    this on a loopback address unless they deliberately want LAN access.
    """
    output = Path(out_dir).expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    normalized_default_url = normalize_base_url(default_url)

    app = Flask(__name__)
    app.config.update(
        MAX_CONTENT_LENGTH=MAX_REQUEST_BYTES,
        JSON_SORT_KEYS=False,
    )
    build_lock = threading.Lock()
    hits_lock = threading.Lock()
    recent_hits: deque = deque(maxlen=200)
    console = Console()

    @app.route("/hit/<path:endpoint>", methods=["GET", "HEAD"])
    def callback_hit(endpoint: str):
        now = time.time()
        iso = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        headers_dict = dict(request.headers)
        src_ip = extract_client_ip(headers_dict, request.remote_addr or "127.0.0.1")
        country = extract_country(headers_dict)
        geo = lookup_ip(src_ip, headers_dict)
        if geo.get("country_code"):
            country = geo["country_code"]
        ua = request.headers.get("User-Agent", "")
        token = request.args.get("id", "")
        kind = endpoint.strip("/") or "unknown"
        profile_key = ENDPOINT_TO_PROFILE.get(kind)
        display_kind = PROFILES[profile_key]["display"] if profile_key else kind
        client = classify_client(ua)

        event = {
            "ts": now,
            "iso": iso,
            "kind": kind,
            "display_kind": display_kind,
            "token": token,
            "src_ip": src_ip,
            "country": country,
            "geo": geo,
            "client": client,
            "user_agent": ua,
            "path": request.path,
            "query": dict(request.args),
            "headers": headers_dict,
        }
        with hits_lock:
            recent_hits.appendleft(event)

        loc_str = format_location(geo)
        loc_display = f" ({loc_str})" if loc_str and loc_str != "Unknown Location" else (f"  ({country})" if country else "")

        # Send visitor log directly to stdout and terminal console
        sys.stdout.write(
            f"\n[CANARY HIT] {display_kind} "
            f"token={token or '-'} from {src_ip}{loc_display} ({client}) [{iso}]\n"
        )
        sys.stdout.flush()

        hit_event = HitEvent(
            ts=now,
            kind=kind,
            token=token,
            method=request.method,
            src_ip=src_ip,
            client=client,
            user_agent=ua,
            path=request.path,
            query=dict(request.args),
            headers=headers_dict,
            country=country,
            geo=geo,
        )
        console.print(
            Panel(
                format_visitor_dossier(hit_event),
                title="CALLBACK HIT: VISITOR DOSSIER",
                border_style="bright_black",
                title_align="left",
            )
        )

        if request.args.get("img") or kind == "extstream":
            return Response(_GIF_PIXEL, mimetype="image/gif")

        return Response(stealth_blank_page(kind, token), mimetype="text/html; charset=utf-8")

    @app.post("/api/telemetry")
    def api_telemetry():
        data = request.get_json(silent=True) or {}
        headers_dict = dict(request.headers)
        src_ip = extract_client_ip(headers_dict, request.remote_addr or "127.0.0.1")
        token = data.get("token", "")
        with hits_lock:
            for hit in recent_hits:
                if token and hit.get("token") == token:
                    hit.setdefault("telemetry", {}).update(data)
                    break
                elif not token and hit.get("src_ip") == src_ip:
                    hit.setdefault("telemetry", {}).update(data)
                    break
        console.print(
            Panel(
                format_telemetry_dossier(token, src_ip, data),
                title="DEVICE HARDWARE TELEMETRY",
                border_style="bright_black",
                title_align="left",
            )
        )
        return Response("", status=204)

    @app.get("/api/hits")
    def api_hits():
        with hits_lock:
            hits_copy = list(recent_hits)
        return jsonify(ok=True, hits=hits_copy)

    @app.get("/")
    def index():
        current_port = urlsplit(normalized_default_url).port or DEFAULT_WEB_PORT
        lan_ip = detect_lan_ip()
        return render_template(
            "index.html",
            version=__version__,
            ascii_logo=CANARY_ASCII_LOGO,
            pdf_methods=PDF_CANARY_METHODS,
            default_ip=lan_ip,
            default_port=current_port,
            default_text=default_text,
            default_url=normalized_default_url,
            out_dir=str(output),
            profiles=_profile_rows(),
        )

    @app.post("/api/build")
    def api_build():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="request body must be a JSON object"), 400

        if "text" in payload:
            text = payload.get("text")
            if not isinstance(text, str):
                return jsonify(error="visible text must be a string"), 400
            text = " ".join(text.split())
            if not text:
                return jsonify(error="visible text cannot be empty"), 400
            if len(text) > MAX_VISIBLE_TEXT:
                return jsonify(
                    error=f"visible text is limited to {MAX_VISIBLE_TEXT} characters"
                ), 400
        else:
            text = default_text

        # Construct callback URL from ip and port if url not explicitly passed
        raw_url = payload.get("url", "")
        ip = payload.get("ip")
        port = payload.get("port")
        if (not raw_url or not isinstance(raw_url, str) or not raw_url.strip()) and ip and port:
            raw_url = f"http://{ip}:{port}"

        try:
            base_url = normalize_base_url(
                raw_url.strip() if isinstance(raw_url, str) and raw_url.strip() else normalized_default_url
            )
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

        # Select PDF profiles
        if "profiles" in payload:
            selected = payload.get("profiles")
            if not isinstance(selected, list) or not selected:
                return jsonify(error="select at least one PDF mechanism"), 400
        else:
            profile_choice = payload.get("profile") or payload.get("method")
            if profile_choice:
                if profile_choice == "all":
                    selected = list(PROFILE_ORDER)
                elif profile_choice in PROFILES:
                    selected = [profile_choice]
                else:
                    selected = None
                    for m in PDF_CANARY_METHODS:
                        if m["key"] == profile_choice or m["display"] == profile_choice:
                            selected = list(PROFILE_ORDER) if m["key"] == "all" else [m["key"]]
                            break
                    if not selected:
                        selected = ["link"]
            else:
                selected = ["link"]

        if not isinstance(selected, list) or not selected:
            return jsonify(error="select at least one PDF mechanism"), 400
        unknown = [key for key in selected if not isinstance(key, str) or key not in PROFILES]
        if unknown:
            return jsonify(error=f"unknown PDF mechanism: {unknown[0]!r}"), 400
        wanted = {key for key in selected}
        keys = [key for key in PROFILE_ORDER if key in wanted]

        started = time.perf_counter()
        results: List[Dict[str, Any]] = []
        errors: List[Dict[str, str]] = []
        with build_lock:
            for key in keys:
                try:
                    result = build_profile(
                        key, text, base_url, str(output), font_path=font_path)
                    results.append(_result_payload(result))
                except Exception as exc:
                    detail = str(exc) or type(exc).__name__
                    errors.append({
                        "profile": key,
                        "display": PROFILES[key]["display"],
                        "error": detail,
                    })
        duration_ms = round((time.perf_counter() - started) * 1000)

        status = 200 if results else 422
        return jsonify(
            ok=bool(results),
            base_url=base_url,
            output=str(output),
            duration_ms=duration_ms,
            results=results,
            errors=errors,
        ), status

    @app.get("/files/<path:filename>")
    def download(filename: str):
        name = Path(filename).name
        if name != filename or not _FILE_RE.fullmatch(name):
            abort(404)
        return send_from_directory(
            output, name, mimetype="application/pdf",
            as_attachment=False, download_name=name)

    @app.after_request
    def harden(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not request.path.startswith("/hit/"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; style-src 'self'; script-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
                "form-action 'self'; frame-ancestors 'none'"
            )
        if request.path == "/" or request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(413)
    def request_too_large(_error):
        return jsonify(error="request body is too large"), 413

    return app


def serve_web(bind: str, port: int, out_dir: str, default_url: str,
              font_path: Optional[str] = None, open_browser: bool = False,
              console: Optional[Console] = None) -> None:
    console = console or Console()
    app = create_app(out_dir, default_url, font_path=font_path)

    try:
        server = make_server(bind, port, app, threaded=True)
    except OSError as exc:
        console.print(f"[bold red]cannot bind {bind}:{port}[/] - {exc}")
        raise SystemExit(1) from exc

    actual_port = server.server_port
    display_host = "127.0.0.1" if bind in ("", "0.0.0.0", "::") else bind
    local_url = f"http://{display_host}:{actual_port}"

    info = Text()
    info.append("Local     ", style="dim")
    info.append(local_url, style="bold cyan")
    if bind in ("0.0.0.0", "::"):
        info.append("\nLAN       ", style="dim")
        info.append(f"http://{detect_lan_ip()}:{actual_port}", style="bold yellow")
    info.append("\nOutput    ", style="dim")
    info.append(str(Path(out_dir).expanduser().resolve()), style="white")
    info.append("\nDefault   ", style="dim")
    info.append(default_url, style="cyan")
    info.append("\nAccent    ", style="dim")
    info.append("signal blue (configurable in settings)", style="white")
    info.append("\nStop      ", style="dim")
    info.append("Ctrl+C", style="white")
    console.print(Panel(
        info,
        title=f"CanaryPDF Web Build Console v{__version__}",
        border_style="cyan",
        title_align="left",
    ))
    if bind in ("0.0.0.0", "::"):
        console.print(
            "[yellow]warning:[/] the build console has no authentication. "
            "Keep it on a trusted network.")

    if open_browser:
        webbrowser.open(local_url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[yellow]stopping web console...[/]")
    finally:
        server.shutdown()
