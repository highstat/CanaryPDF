"""Post-build verification: static tag scan plus extraction ground truth.

The tag scan reports three counts per tag:

* raw - plain substring occurrences in the raw file bytes, what a naive
  scanner sees (embedded font names and binary data can create false hits);
* deep - occurrences after a real PDF parser decodes every stream and object,
  including /ObjStm-compressed and hex-encoded content;
* structure - actual dictionary keys and PDF names in the parsed object model.

A profile that shows "/URI raw=0, deep=1, structure=1" is the interesting
case: the mechanism exists, but raw-byte string searches cannot see it.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List

import pikepdf
from pdfminer.high_level import extract_text as _pdfminer_extract
from pypdf import PdfReader
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .builder import BuildResult

logging.getLogger("pdfminer").setLevel(logging.ERROR)

SCAN_TAGS = (
    "/URI", "/OpenAction", "/AA", "/JS", "/JavaScript", "/ToUnicode",
    "/ActualText", "/ObjStm", "/Link", "/Launch", "/RichMedia", "/EmbeddedFile",
)

REPORT_TAGS = ("/URI", "/OpenAction", "/AA", "/JS", "/ToUnicode",
               "/ActualText", "/ObjStm", "/Link")

URL_RE = re.compile(r"https?://[^\s<>\"'`\\)\]]+", re.IGNORECASE)


def find_urls(*texts: str) -> List[str]:
    """URLs across the given texts, in first-seen order."""
    ordered: List[str] = []
    for text in texts:
        for url in URL_RE.findall(text):
            url = url.rstrip(".,;")
            if url not in ordered:
                ordered.append(url)
    return ordered


_TAG_PATTERNS: Dict[str, "re.Pattern[bytes]"] = {}


def _tag_pattern(tag: str) -> "re.Pattern[bytes]":
    pattern = _TAG_PATTERNS.get(tag)
    if pattern is None:
        # A PDF name ends at whitespace or a delimiter. Requiring that
        # boundary stops /AAAAAA+ArialMT from counting as /AA.
        pattern = re.compile(re.escape(tag.encode()) + rb"(?![A-Za-z0-9])")
        _TAG_PATTERNS[tag] = pattern
    return pattern


def _count_tag(data: bytes, tag: str) -> int:
    return len(_tag_pattern(tag).findall(data))


def _empty_tag_counts() -> Dict[str, int]:
    return {tag: 0 for tag in SCAN_TAGS}


def _is_binary_stream(stream: pikepdf.Stream) -> bool:
    """Font programs, images, and xref streams carry bytes that can contain
    tag-like text by coincidence. They are not PDF syntax, so the parsed scan
    leaves them out."""
    if "/Length1" in stream:
        return True
    if str(stream.get("/Subtype", "")) in (
            "/Image", "/Type1C", "/OpenType", "/CIDFontType0C"):
        return True
    return str(stream.get("/Type", "")) == "/XRef"


def _stream_syntax(stream: pikepdf.Stream) -> bytes:
    pieces: List[str] = []
    for key, value in stream.items():
        pieces.append(str(key))
        if isinstance(value, pikepdf.Name):
            pieces.append(str(value))
        elif isinstance(value, pikepdf.Array):
            pieces.extend(str(item) for item in value
                          if isinstance(item, pikepdf.Name))
    return " ".join(pieces).encode("latin-1", "replace")


def _parsed_parts(pdf: pikepdf.Pdf) -> List[bytes]:
    parts: List[bytes] = []
    for obj in pdf.objects:
        try:
            if isinstance(obj, pikepdf.Stream):
                parts.append(_stream_syntax(obj))
                if not _is_binary_stream(obj):
                    parts.append(obj.read_bytes())
            elif obj is not None:
                parts.append(obj.unparse())
        except Exception:
            continue
    return parts


def _structural_counts(pdf: pikepdf.Pdf) -> Dict[str, int]:
    """Count tags where they appear in the parsed object model, not in the
    bytes of embedded fonts or images. This is the count that proves whether a
    behavior exists in the document structure."""
    counts = _empty_tag_counts()
    seen = set()

    def marker(obj) -> object:
        if getattr(obj, "is_indirect", False):
            return obj.objgen
        return id(obj)

    def walk(obj) -> None:
        if obj is None:
            return
        key = marker(obj)
        if key in seen:
            return
        seen.add(key)
        if isinstance(obj, (pikepdf.Dictionary, pikepdf.Stream)):
            for name, value in obj.items():
                name = str(name)
                if name in counts:
                    counts[name] += 1
                if isinstance(value, pikepdf.Name):
                    value = str(value)
                    if value in counts:
                        counts[value] += 1
                elif isinstance(value, (pikepdf.Dictionary, pikepdf.Stream,
                                        pikepdf.Array)):
                    walk(value)
        elif isinstance(obj, pikepdf.Array):
            for value in obj:
                if isinstance(value, pikepdf.Name):
                    value = str(value)
                    if value in counts:
                        counts[value] += 1
                else:
                    walk(value)

    for obj in pdf.objects:
        walk(obj)

    # /ActualText lives in a content stream, not as an object key.
    for obj in pdf.objects:
        if not isinstance(obj, pikepdf.Stream) or _is_binary_stream(obj):
            continue
        try:
            data = obj.read_bytes()
        except Exception:
            continue
        counts["/ActualText"] += _count_tag(data, "/ActualText")
    return counts


def scan_tags(path: str) -> Dict[str, Dict[str, int]]:
    raw = Path(path).read_bytes()
    deep_parts: List[bytes] = []
    structural = _empty_tag_counts()
    try:
        with pikepdf.open(path) as pdf:
            deep_parts.extend(_parsed_parts(pdf))
            structural = _structural_counts(pdf)
    except Exception:
        pass
    counts: Dict[str, Dict[str, int]] = {}
    for tag in SCAN_TAGS:
        needle = tag.encode()
        counts[tag] = {
            "raw": raw.count(needle),
            "deep": sum(_count_tag(part, tag) for part in deep_parts),
            "structure": structural.get(tag, 0),
        }
    return counts


def extract_with_pypdf(path: str) -> str:
    reader = PdfReader(path)
    return "\n".join((page.extract_text() or "") for page in reader.pages).strip()


def extract_with_pdfminer(path: str) -> str:
    return (_pdfminer_extract(path) or "").strip()


def extract_with_pdftotext(path: str) -> str:
    binary = shutil.which("pdftotext")
    if not binary:
        raise RuntimeError("pdftotext (poppler) not installed")
    result = subprocess.run([binary, "-q", str(path), "-"], capture_output=True, text=True)
    return result.stdout.strip()


def extract_views(path: str) -> Dict[str, str]:
    views: Dict[str, str] = {}
    for name, fn in (("pypdf", extract_with_pypdf),
                     ("pdfminer.six", extract_with_pdfminer),
                     ("pdftotext", extract_with_pdftotext)):
        try:
            views[name] = fn(path)
        except Exception as exc:
            views[name] = f"<extraction unavailable: {exc}>"
    return views


def trim_text(text: str, limit: int = 110) -> str:
    flat = " ".join(text.split())
    if len(flat) <= limit:
        return flat
    return flat[: limit - 3] + "..."


def print_build_report(result: BuildResult, console: Console) -> None:
    views = extract_views(result.path)
    tags = scan_tags(result.path)

    body = Table.grid(padding=(0, 2, 0, 1))
    body.add_column(style="dim", justify="right")
    body.add_column()

    body.add_row("file", str(result.path))
    body.add_row("callback", Text(result.url, style="white"))
    body.add_row("human sees", Text(trim_text(result.visible_text, 140), style="dim"))

    honored: List[str] = []
    for engine, text in views.items():
        leaked = result.url in text.replace("\n", "")
        if leaked:
            honored.append(engine)
        line = Text(trim_text(text) or "<empty>",
                    style="bold white" if leaked else "dim")
        if leaked:
            line.append("   <- contains callback URL", style="bold white")
        body.add_row(engine, line)

    if result.profile == "actualtext":
        if honored:
            note = Text("honored by " + ", ".join(honored), style="bold white")
        else:
            note = Text(
                "ignored by the installed extractors; the simulate command "
                "still finds the URL in the marked-content stream",
                style="dim")
        body.add_row("actualtext", note)

    body.add_row("tag scan", tags_table(tags))
    body.add_row(
        "reading",
        Text("structure counts the parsed object model; raw-byte matches "
             "inside font data are noise", style="dim"),
    )
    console.print(Panel(
        body,
        title=f"{result.display} - {os.path.basename(result.path)}",
        border_style="bright_black", expand=False,
    ))


def tags_table(tags: Dict[str, Dict[str, int]]) -> Table:
    table = Table(box=box.SIMPLE_HEAD, pad_edge=False, padding=(0, 2, 0, 0))
    table.add_column("tag")
    table.add_column("raw bytes", justify="right")
    table.add_column("parsed", justify="right")
    table.add_column("structure", justify="right")
    for tag in REPORT_TAGS:
        entry = tags.get(tag, {"raw": 0, "deep": 0, "structure": 0})
        raw_count = entry["raw"]
        structure_count = entry.get("structure", 0)
        raw_style = "dim" if raw_count == 0 else "white"
        if structure_count:
            raw_style = "bold white"
        raw_cell = Text(str(raw_count), style=raw_style)
        deep_cell = Text(str(entry["deep"]),
                         style="white" if entry["deep"] else "dim")
        structure_cell = Text(
            str(structure_count),
            style="dim" if structure_count == 0 else "bold white")
        table.add_row(tag, raw_cell, deep_cell, structure_cell)
    return table
