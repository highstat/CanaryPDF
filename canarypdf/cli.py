"""Command line interface."""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlsplit

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from . import (DEFAULT_OUT_DIR, DEFAULT_PORT, DEFAULT_VISIBLE_TEXT,
               DEFAULT_WEB_PORT, PROFILES, PROFILE_ORDER, __version__)
from . import builder, listener
from .netutil import all_local_ipv4, detect_lan_ip, resolve_base_url
from .simulate import fire_and_display, simulate as run_simulate
from .simulate import _collect_urls as _collect_pdf_urls
from .tunnel import CloudflareTunnel, get_cloudflared_path
from .verifier import (extract_views, find_urls, print_build_report, scan_tags,
                       tags_table, trim_text)

ASCII_LOGO = r"""   ______                                _____  _____  ______ 
  / ____/___ _____  ____ ________  __   / __ \/ __ \/ ____/
 / /   / __ `/ __ \/ __ `/ ___/ / / /  / /_/ / / / / /_    
/ /___/ /_/ / / / / /_/ / /  / /_/ /  / ____/ /_/ / __/    
\____/\__,_/_/ /_/\__,_/_/   \__, /  /_/   /_____/_/       
                            /____/                         """

_EPILOG = """examples:
  canarypdf
  canarypdf listen --port 8080
  canarypdf build --profile link --url http://192.168.1.171:8080
  canarypdf simulate canary-output/canary_link_*.pdf
"""


def _cmd_ip(args, console: Console) -> int:
    lan = all_local_ipv4()[0]
    table = Table(title=f"CanaryPDF v{__version__} - network detection", box=box.SIMPLE)
    table.add_column("address")
    table.add_column("suggested base url")
    for ip in all_local_ipv4():
        style = "bold white" if ip == lan else "dim"
        table.add_row(Text(ip, style=style), Text(f"http://{ip}:{DEFAULT_PORT}", style=style))
    console.print(table)
    console.print(f"primary LAN address: [bold white]{lan}[/] - "
                  f"build defaults callbacks to http://{lan}:{DEFAULT_PORT}")
    return 0


def _cmd_build(args, console: Console) -> int:
    base_url = resolve_base_url(args.url, args.port)
    fire_after = getattr(args, "fire", False)
    timeout = getattr(args, "timeout", 5.0)
    any_host = getattr(args, "any_host", False)

    visible_text = args.text
    if len(visible_text) > 160:
        visible_text = visible_text[:160]

    info = Text()
    info.append("callback base  ", style="dim")
    info.append(base_url, style="bold white")
    info.append("\nvisible text  ", style="dim")
    info.append(visible_text, style="white")
    info.append("\noutput dir    ", style="dim")
    info.append(str(Path(args.out).resolve()), style="white")
    info.append("\nprofiles      ", style="dim")
    info.append(args.profile, style="white")
    if fire_after:
        info.append("\nauto-fire     ", style="dim")
        info.append("enabled - callbacks fired immediately after build", style="dim")
    console.print(Panel(info, title=f"CanaryPDF build v{__version__}",
                        border_style="bright_black", title_align="left"))

    profiles = PROFILE_ORDER if args.profile == "all" else [args.profile]
    results: List[builder.BuildResult] = []
    for key in profiles:
        try:
            result = builder.build_profile(key, visible_text, base_url, args.out, args.font)
        except Exception as exc:
            console.print(f"[dim]FAIL {PROFILES[key]['display']}: {exc}[/]")
            continue
        line = Text()
        line.append("built  ", style="dim")
        line.append(Path(result.path).name, style="bold white")
        line.append("   ")
        line.append(result.url, style="white")
        console.print(line)
        results.append(result)

    if not results:
        console.print("[dim]no PDFs were built[/]")
        return 1

    console.print()
    console.rule("[dim]post-build verification[/]")
    for result in results:
        console.print()
        print_build_report(result, console)
    console.print()

    if fire_after:
        console.rule("[dim]auto-fire: dispatching callback URLs[/]")
        console.print()
        total_fired = 0
        for result in results:
            console.print(Rule(f"{result.display}  {Path(result.path).name}",
                               style="dim"))
            try:
                found = _collect_pdf_urls(result.path)
            except Exception as exc:
                console.print(f"[dim]URL collection failed: {exc}[/]")
                continue
            total_fired += fire_and_display(
                found, console, any_host=any_host, timeout=timeout)
        console.print()
        if total_fired:
            console.print(
                f"[bold white]Total callbacks confirmed: {total_fired}[/]  "
                "Check the listener terminal for incoming request details.")
        else:
            console.print(
                "[dim]No callbacks reached the listener.[/] "
                "Is the listener running? Try: python3 main.py listen")
        console.print()

    listen_after = getattr(args, "listen", False)
    if listen_after:
        port = urlsplit(base_url).port or DEFAULT_PORT
        console.rule("[dim]watching for visitor callbacks[/]")
        console.print(f"[dim]Listening on port {port}. Press Ctrl+C to stop.[/]\n")
        jsonl = str(Path(args.out) / "hits.jsonl")
        listener.serve(bind="0.0.0.0", port=port, out_dir=args.out,
                       jsonl_path=jsonl, use_ui=False, bell=True,
                       console=console)
        return 0

    console.print(_next_steps(results, base_url))
    return 0


def _next_steps(results: List[builder.BuildResult], base_url: str) -> Panel:
    port = urlsplit(base_url).port or DEFAULT_PORT
    lines = Text()
    lines.append("1. Start the listener:\n", style="dim")
    lines.append(f"   python3 main.py listen --port {port}\n", style="white")
    lines.append("2. Fire callback locally:\n", style="dim")
    for result in results:
        lines.append(f"   python3 main.py simulate {result.path}\n", style="white")
    lines.append("3. Network download link:\n", style="dim")
    lan = all_local_ipv4()[0]
    lines.append(f"   http://{lan}:{port}/files/\n", style="bold white")
    return Panel(lines, title="Next steps", border_style="bright_black", title_align="left")


def _cmd_simulate(args, console: Console) -> int:
    return run_simulate(args.file, console, any_host=args.any_host,
                        fire=not args.no_fire, timeout=args.timeout)


def _cmd_scan(args, console: Console) -> int:
    if not os.path.isfile(args.file):
        console.print(f"[dim]no such file:[/] {args.file}")
        return 2
    console.print(f"[bold]static tag scan[/]  {args.file}")
    console.print(tags_table(scan_tags(args.file)))
    console.print("[dim]structure = parsed PDF object model; raw byte matches "
                  "inside embedded fonts are noise[/]")
    console.print()

    views = extract_views(args.file)
    for engine, text in views.items():
        console.print(Panel(trim_text(text, 500) or "<empty>", title=engine,
                            border_style="bright_black", title_align="left"))
    urls = find_urls(*views.values())
    if urls:
        console.print("[bold white]URLs found in extracted text:[/]")
        for url in urls:
            console.print(f"  {url}")
    return 0


def _cmd_listen(args, console: Console) -> int:
    jsonl: Optional[str] = None
    if not args.no_jsonl:
        jsonl = args.jsonl or str(Path(args.out) / "hits.jsonl")
    listener.serve(bind=args.bind, port=args.port, out_dir=args.out,
                   jsonl_path=jsonl, use_ui=not args.no_ui, bell=args.bell,
                   console=console)
    return 0


def _show_startup(console: Console) -> None:
    if console.is_terminal:
        steps = [
            "initializing core modules",
            "loading stealth engines",
            "configuring telemetry listener",
            "ready",
        ]
        for i, msg in enumerate(steps):
            bar = "■" * ((i + 1) * 5)
            pad = " " * (20 - len(bar))
            pct = (i + 1) * 25
            console.print(f"[dim][{bar}{pad}][/] [white]{pct}%[/] [dim]{msg}...[/]", end="\r")
            time.sleep(0.08)
        console.print(" " * 65, end="\r")

    console.print(f"[bold white]{ASCII_LOGO}[/]")
    console.print(f"[bold white]CANARYPDF[/] [dim]v{__version__}  stealth pdf canary generator & listener[/]\n")


def _prompt(console: Console, label: str, default: str) -> str:
    prompt_str = f"  {label} [{default}]: " if default else f"  {label}: "
    try:
        val = console.input(prompt_str)
        return val.strip() or default
    except (EOFError, KeyboardInterrupt):
        console.print()
        return default


def _cmd_interactive(args: Optional[argparse.Namespace], console: Console) -> int:
    _show_startup(console)

    console.print("[dim]Select trigger mechanism:[/]")
    console.print("  [white]1[/]  [bold white]Remote Resource[/]   [dim]External stream (/XObject /FS /URL - 0-click on render)[/]")
    console.print("  [white]2[/]  [bold white]Hidden Link-Tap[/]   [dim]Full-page transparent link (fires on tap/click)[/]")
    console.print("  [white]3[/]  [bold white]Auto-Open Canary[/]  [dim]Document OpenAction trigger (fires on file open)[/]")
    console.print("  [white]4[/]  [bold white]ToUnicode CMap[/]    [dim]Font character remap (fires on copy/paste or extraction)[/]")
    console.print("  [white]5[/]  [bold white]ActualText[/]        [dim]Marked-content span (fires on text extraction)[/]")
    console.print("  [white]6[/]  [bold white]All Profiles[/]      [dim]Generate all 5 canary files[/]")
    console.print()

    default_ip = detect_lan_ip()
    default_port = getattr(args, "port", None) or 8080

    choice = _prompt(console, "Mechanism [1-6]", default="1")
    mapping = {
        "1": "extstream",
        "2": "link",
        "3": "autoopen",
        "4": "tounicode",
        "5": "actualtext",
        "6": "all",
    }
    profile_key = mapping.get(choice.strip(), "extstream")

    console.print("\n[dim]Select hosting endpoint:[/]")
    console.print("  [white]1[/]  [bold white]Cloudflare Tunnel[/]  [dim]Free public HTTPS (*.trycloudflare.com) - global access (auto-installs if needed)[/]")
    console.print("  [white]2[/]  [bold white]Localhost / LAN[/]    [dim]Local network IP only[/]")
    console.print()

    host_choice = _prompt(console, "Hosting [1-2]", default="1")
    use_tunnel = host_choice.strip() == "1"

    port_str = _prompt(console, "Local Port", default=str(getattr(args, "port", None) or 8080))
    try:
        port = int(port_str.strip())
    except ValueError:
        port = 8080

    tunnel_instance: Optional[CloudflareTunnel] = None
    if use_tunnel:
        console.print("[dim]Starting Cloudflare HTTPS tunnel...[/]")
        try:
            tunnel_instance = CloudflareTunnel(port)
            base_url = tunnel_instance.start(console=console, timeout=30.0)
            console.print(f"  [bold white]Public URL:[/] [white]{base_url}[/]\n")
        except Exception as exc:
            console.print(f"[dim]Failed to start Cloudflare tunnel: {exc}. Falling back to LAN.[/]\n")
            use_tunnel = False
            tunnel_instance = None

    if not use_tunnel:
        default_ip = detect_lan_ip()
        ip = _prompt(console, "Target Host / IP", default=default_ip)
        base_url = f"http://{ip}:{port}"

    raw_text = _prompt(console, "Stealth Text (press Enter for blank page)", default="")
    payload_text = raw_text.strip() or "Document"

    out_dir = getattr(args, "out", None) or DEFAULT_OUT_DIR
    os.makedirs(out_dir, exist_ok=True)

    console.print(f"\n[dim]Building stealth PDF(s)...[/]")
    profiles_to_build = PROFILE_ORDER if profile_key == "all" else [profile_key]
    results: List[builder.BuildResult] = []
    for key in profiles_to_build:
        try:
            res = builder.build_profile(key, payload_text, base_url, out_dir)
            results.append(res)
            console.print(f"  [bold white]{Path(res.path).name}[/] [dim]({res.display})[/]")
            console.print(f"    download: [white]{base_url}/files/{Path(res.path).name}[/]")
            console.print(f"    callback: [dim]{res.url}[/]")
        except Exception as exc:
            console.print(f"  [dim]Error building {key}: {exc}[/]")

    if not results:
        if tunnel_instance:
            tunnel_instance.stop()
        console.print("[dim]No profiles were built.[/]")
        return 1

    console.print(f"\n[dim]Starting callback listener on[/] [bold white]0.0.0.0:{port}[/] [dim]({base_url})...[/]")
    console.print("[dim]Callbacks will appear below. Press Ctrl+C to stop.[/]\n")

    jsonl = str(Path(out_dir) / "hits.jsonl")
    try:
        return listener.serve(bind="0.0.0.0", port=port, out_dir=out_dir,
                              jsonl_path=jsonl, use_ui=False, bell=False,
                              console=console)
    finally:
        if tunnel_instance:
            console.print("[dim]Stopping Cloudflare tunnel...[/]")
            tunnel_instance.stop()


def _cmd_web(args, console: Console) -> int:
    return _cmd_interactive(args, console)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="canarypdf",
        description="Build split-view and canary-test PDFs, watch callbacks live.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"canarypdf {__version__}")
    sub = parser.add_subparsers(dest="command", required=False)

    p_listen = sub.add_parser("listen", help="run the live telemetry listener")
    p_listen.add_argument("--port", type=int, default=DEFAULT_PORT)
    p_listen.add_argument("--bind", default="0.0.0.0")
    p_listen.add_argument("--out", default=DEFAULT_OUT_DIR,
                          help="directory served at /files/ (default canary-output)")
    p_listen.add_argument("--jsonl", default=None,
                          help="hits log path (default <out>/hits.jsonl)")
    p_listen.add_argument("--no-jsonl", action="store_true")
    p_listen.add_argument("--no-ui", action="store_true",
                          help="plain log instead of the live dashboard")
    p_listen.add_argument("--bell", action="store_true",
                          help="terminal bell on each hit")

    p_web = sub.add_parser("web", help="run the interactive terminal console")
    p_web.add_argument("--port", type=int, default=DEFAULT_WEB_PORT)
    p_web.add_argument("--bind", default="0.0.0.0",
                       help="interface for the listener (default 0.0.0.0)")
    p_web.add_argument("--out", default=DEFAULT_OUT_DIR,
                       help="directory for generated PDFs (default canary-output)")
    p_web.add_argument("--url", default=None,
                       help="default callback base URL")
    p_web.add_argument("--font", default=None,
                       help="explicit .ttf path for profiles 1, 2, and 4")
    p_web.add_argument("--open", action="store_true")

    p_build = sub.add_parser("build", help="build one profile or the full test pack")
    p_build.add_argument("--profile", choices=[*PROFILE_ORDER, "all"], default="all")
    p_build.add_argument("--text", default=DEFAULT_VISIBLE_TEXT,
                         help="visible text rendered on the page")
    p_build.add_argument("--url", default=None,
                         help="callback base URL (default: auto-detected LAN IP)")
    p_build.add_argument("--port", type=int, default=DEFAULT_PORT,
                         help="used when --url is omitted")
    p_build.add_argument("--out", default=DEFAULT_OUT_DIR)
    p_build.add_argument("--font", default=None,
                         help="explicit .ttf path for profiles 1, 2, and 4")
    p_build.add_argument("--fire", action="store_true",
                         help="after building, fire all callback URLs and log results")
    p_build.add_argument("--listen", action="store_true",
                         help="keep terminal open and listen for callbacks immediately")
    p_build.add_argument("--any-host", action="store_true",
                         help="fire callbacks even when the target is a foreign host")
    p_build.add_argument("--timeout", type=float, default=5.0,
                         help="HTTP timeout in seconds for auto-fire (default 5)")

    p_sim = sub.add_parser("simulate", help="extract URLs from a PDF and fire them")
    p_sim.add_argument("file")
    p_sim.add_argument("--any-host", action="store_true",
                       help="fire URLs on foreign hosts too")
    p_sim.add_argument("--no-fire", action="store_true",
                       help="show discovered URLs only")
    p_sim.add_argument("--timeout", type=float, default=5.0)

    p_scan = sub.add_parser("scan", help="static tag scan and extraction preview")
    p_scan.add_argument("file")

    sub.add_parser("ip", help="show detected local addresses and base URLs")
    return parser


_COMMANDS = {
    "listen": _cmd_listen,
    "web": _cmd_web,
    "build": _cmd_build,
    "simulate": _cmd_simulate,
    "scan": _cmd_scan,
    "ip": _cmd_ip,
}


def main(argv: Optional[List[str]] = None) -> int:
    console = Console()
    raw_args = sys.argv[1:] if argv is None else argv
    if not raw_args:
        return _cmd_interactive(None, console)
    args = _build_parser().parse_args(raw_args)
    if not args.command:
        return _cmd_interactive(args, console)
    try:
        return _COMMANDS[args.command](args, console)
    except ValueError as exc:
        console.print(f"[dim]error:[/] {exc}")
        return 2
    except KeyboardInterrupt:
        console.print("\n[dim]interrupted[/]")
        return 130
