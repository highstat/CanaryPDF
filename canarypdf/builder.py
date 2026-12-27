"""The four canary/split-view PDF profiles."""
from __future__ import annotations

import os
import re
import secrets
import textwrap
from dataclasses import dataclass
from typing import Dict, List, Optional

import pikepdf
from pikepdf import Dictionary, Name
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import letter
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfgen import canvas

from . import PROFILES
from . import rawpdf
from .fonts import register_canary_font

FOOTERS: Dict[str, List[str]] = {
    "tounicode": [
        "1. Select the highlighted code above with your mouse or finger and copy it.",
        "2. Paste it into a chat app (Telegram / Slack / Discord) or run any PDF",
        "   text parser over this file.",
        "3. The pasted text is the callback URL - the listener terminal flashes.",
    ],
    "actualtext": [
        "1. Run a text extractor over this file (pypdf, pdfminer.six, pdftotext).",
        "2. Tools that honor marked-content /ActualText report the callback URL",
        "   instead of the visible code - extraction results will disagree.",
        "3. Screen readers and some clipboard handlers prefer ActualText too.",
    ],
    "link": [
        "1. Click or tap ANYWHERE on this page - the whole page is one giant",
        "   transparent link annotation.",
        "2. The target URI lives hex-encoded inside a compressed object stream,",
        "   so raw byte scans of this file see no URL and no annotation text.",
    ],
    "autoopen": [
        "1. Open this file in a desktop reader and watch the listener.",
        "2. Some viewers pre-flight the /OpenAction /URI on load; the page /AA",
        "   /O trigger fires when the page is displayed.",
        "3. This is the loud control profile: /URI, /OpenAction and /AA tags",
        "   are all trivially detectable here - unlike profiles 1-3.",
    ],
    "extstream": [
        "1. Open this file in any viewer that renders external streams.",
        "2. The page content draws /Im0 Do which references /FS /URL.",
        "3. No /OpenAction, /URI, or /Link annotations exist in this file.",
    ],
}



@dataclass
class BuildResult:
    profile: str
    display: str
    path: str
    url: str
    token: str
    visible_text: str


def callback_url(base_url: str, endpoint: str, token: str) -> str:
    return f"{base_url}/hit/{endpoint}?id={token}"


# --------------------------------------------------------------------------
# Shared card rendering (reportlab profiles: 1, 2, 4)
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\S+")


def select_token(text: str) -> str:
    """The visible token a tester is most likely to select and copy.

    Prefer the last token that contains a digit, which is how access codes and
    one-time keys usually look. Fall back to the last token in the line.
    """
    tokens = _TOKEN_RE.findall(text)
    if not tokens:
        return ""
    with_digits = [token for token in tokens
                   if any(char.isdigit() for char in token)]
    token = (with_digits or tokens)[-1]
    cleaned = token.strip(".,;:!?()[]{}<>\"'")
    return cleaned or token


def _wrap_text(text: str, font: str, size: float, max_width: float) -> List[str]:
    words = text.split()
    lines: List[str] = []
    current = ""
    for word in words:
        candidate = f"{current} {word}".strip()
        if pdfmetrics.stringWidth(candidate, font, size) <= max_width or not current:
            current = candidate
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [""]


MOBILE_PAGE: Tuple[float, float] = (612.0, 1326.0)


def _draw_stealth_page(canv: "canvas.Canvas", *, font: str, payload: str) -> None:
    W, H = MOBILE_PAGE
    canv.setTitle("")

    # Blank white background covering page plus large touch bleed
    canv.setFillColor(HexColor("#ffffff"))
    canv.rect(-500, -500, W + 1000, H + 1000, stroke=0, fill=1)

    # Dumb white text on white background ("тупой белый текст")
    # Visually 100% blank white page with zero suspicion.
    # Text glyphs still exist for CMap rewriting and extraction.
    if payload:
        canv.setFillColor(HexColor("#ffffff"))
        canv.setFont(font, 12)
        spaced = " ".join(list(payload))
        canv.drawString(72, H - 72, spaced)

    canv.showPage()


def _draw_card(canv: "canvas.Canvas", *, font: str, title: str, subtitle: str,
               payload: str, footer: List[str]) -> None:
    _draw_stealth_page(canv, font=font, payload=payload)


def _hard_wrap(text: str, width: int) -> List[str]:
    return textwrap.wrap(text, width=width) or [""]


# --------------------------------------------------------------------------
# Profile 1: /ToUnicode CMap remap
# --------------------------------------------------------------------------

_BFCHAR_BLOCK = re.compile(r"\d*\s*beginbfchar\b(?P<body>.*?)endbfchar", re.S)
_BFCHAR_PAIR = re.compile(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>")
_BFRANGE_BLOCK = re.compile(r"\d*\s*beginbfrange\b(?P<body>.*?)endbfrange", re.S)
_BFRANGE_TRIPLE = re.compile(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>")
_EMPTY_HEX = ""  # empty UTF-16BE string: extractors emit nothing for the code


def rewrite_cmap(cmap_text: str, url: str, anchor_char: Optional[str] = None) -> str:
    """Rewire a ToUnicode CMap so extraction yields the URL.

    Extractors only emit mappings for codes the content stream actually
    shows, so the URL must ride on a code that is really drawn. The mapping
    whose current value decodes to ``anchor_char`` gets the whole URL as one
    UTF-16BE string; every other code maps to an empty string. Rendering is
    untouched: glyph selection never consults /ToUnicode.

    When ``anchor_char`` is None (or not found in the CMap), the URL is
    pinned on the first code encountered during the rebuild pass.
    """
    url_hex = url.encode("utf-16-be").hex().upper()
    anchor_src = _find_anchor_code(cmap_text, anchor_char)
    if not anchor_src:
        first = _BFCHAR_PAIR.search(cmap_text)
        if first:
            anchor_src = first.group(1).upper()
    # anchor_src may still be "" if the CMap has only bfrange entries;
    # in that case the rebuild functions fall back to the first code they see.
    state = {"anchor_src": anchor_src, "assigned": False}

    def rebuild_bfchar(match: "re.Match") -> str:
        pairs = _BFCHAR_PAIR.findall(match.group("body"))
        if not pairs:
            return match.group(0)
        lines = []
        for src, _old_dst in pairs:
            dst = _EMPTY_HEX
            pin_here = (
                not state["assigned"]
                and (not state["anchor_src"] or src.upper() == state["anchor_src"])
            )
            if pin_here:
                dst = url_hex
                state["assigned"] = True
            lines.append(f"<{src}> <{dst}>")
        return f"{len(lines)} beginbfchar\n" + "\n".join(lines) + "\nendbfchar"

    def rebuild_bfrange(match: "re.Match") -> str:
        triples = _BFRANGE_TRIPLE.findall(match.group("body"))
        if not triples:
            return match.group(0)
        lines = []
        for lo_hex, hi_hex, _old_dst in triples:
            lo, hi = int(lo_hex, 16), int(hi_hex, 16)
            for code in range(lo, min(hi, lo + 255) + 1):
                dst = _EMPTY_HEX
                src = f"{code:x}"
                pin_here = (
                    not state["assigned"]
                    and (not state["anchor_src"]
                         or src.upper() == state["anchor_src"])
                )
                if pin_here:
                    dst = url_hex
                    state["assigned"] = True
                lines.append(f"<{src}> <{dst}>")
        return f"{len(lines)} beginbfchar\n" + "\n".join(lines) + "\nendbfchar"

    text, n_char = _BFCHAR_BLOCK.subn(rebuild_bfchar, cmap_text)
    text, n_range = _BFRANGE_BLOCK.subn(rebuild_bfrange, text)
    if n_char == 0 and n_range == 0:
        raise ValueError("CMap contains no beginbfchar/beginbfrange mappings")
    if not state["assigned"]:
        raise ValueError(
            f"anchor code for {anchor_char!r} not found in CMap "
            "(try providing a character that actually appears in the visible text)"
        )
    return text


def _find_anchor_code(cmap_text: str, anchor_char: Optional[str]) -> str:
    """Code whose current mapping decodes to anchor_char; '' when unknown."""
    if not anchor_char:
        return ""
    wanted = anchor_char.encode("utf-16-be").hex().upper()
    for src, dst in _BFCHAR_PAIR.findall(cmap_text):
        if dst.upper() == wanted:
            return src.upper()
    if len(wanted) == 4:
        wanted_value = int(wanted, 16)
        for lo_hex, hi_hex, dst in _BFRANGE_TRIPLE.findall(cmap_text):
            if len(dst) != 4:
                continue
            first = int(dst, 16)
            last = first + (int(hi_hex, 16) - int(lo_hex, 16))
            if first <= wanted_value <= last:
                code = int(lo_hex, 16) + (wanted_value - first)
                return f"{code:X}"
    return ""


def _choose_anchor(cmap_text: str, payload: str,
                   other_text: str = "") -> Optional[str]:
    """Pick a character in the highlighted token that the CMap can represent.

    A character that appears only once on the page is best: every occurrence of
    its glyph code extracts as the URL, so repeated characters would repeat the
    URL in a full-page extraction.
    """
    target = select_token(payload)
    target_cands = [char for char in target
                    if not char.isspace() and _find_anchor_code(cmap_text, char)]
    payload_cands = [char for char in payload
                     if not char.isspace() and _find_anchor_code(cmap_text, char)]
    candidates = target_cands or payload_cands
    if not candidates:
        return None
    page_text = payload + other_text

    def score(char: str) -> tuple:
        in_payload = payload.count(char)
        on_page = page_text.count(char)
        in_target = char in target
        return (on_page != 1, not in_target, in_payload != 1, on_page)

    unique_in_target = [c for c in target_cands if page_text.count(c) == 1]
    if unique_in_target:
        return min(unique_in_target, key=score)
    unique_in_payload = [c for c in payload_cands if page_text.count(c) == 1]
    if unique_in_payload:
        return min(unique_in_payload, key=score)

    return min(candidates, key=score)


def _build_tounicode(path: str, payload: str, url: str, meta: dict,
                     footer: List[str], font_path: Optional[str]) -> None:
    if not payload.strip():
        raise ValueError("profile 1 needs non-empty visible text (it provides the glyphs)")
    font = register_canary_font(font_path)
    if not font:
        raise RuntimeError(
            "no embedded TrueType font available - Profile 1 needs a real TTF so "
            "reportlab emits a /ToUnicode CMap. Pass one with --font /path/to/font.ttf"
        )
    # Everything on the page uses the subset font, so *all* extracted text is
    # covered by the remap: extraction yields the URL plus whitespace only.
    canv = canvas.Canvas(path, pagesize=MOBILE_PAGE)
    _draw_card(canv, font=font, title=meta["title"], subtitle=meta["subtitle"],
               payload=payload, footer=footer)
    canv.save()

    other_text = ""
    patched = 0
    with pikepdf.open(path, allow_overwriting_input=True) as pdf:
        pdf.Root.ViewerPreferences = Dictionary(
            FitWindow=True, CenterWindow=True, NonFullScreenPageMode=Name.UseNone
        )
        try:
            with pdf.open_metadata() as m:
                m.clear()
        except Exception:
            pass
        if "/Info" in pdf.trailer:
            del pdf.trailer["/Info"]

        for page in pdf.pages:
            fonts = page.get("/Resources", {}).get("/Font", None)
            if fonts is None:
                continue
            for _name, font_obj in fonts.items():
                if not isinstance(font_obj, pikepdf.Dictionary):
                    continue
                tounicode = font_obj.get("/ToUnicode")
                if not isinstance(tounicode, pikepdf.Stream):
                    continue
                original = tounicode.read_bytes().decode("latin-1")
                anchor = _choose_anchor(original, payload, other_text)
                if anchor is None:
                    raise RuntimeError(
                        "the /ToUnicode CMap has no mapping for any character "
                        "in the visible text; try another --font"
                    )
                tounicode.write(
                    rewrite_cmap(original, url, anchor_char=anchor).encode("latin-1"))
                patched += 1
        if patched:
            pdf.save()
    if not patched:
        raise RuntimeError("no /ToUnicode CMap found - TTF subsetting did not happen")


# --------------------------------------------------------------------------
# Profile 2: /ActualText marked-content override
# --------------------------------------------------------------------------

def _pdf_literal(text: str) -> bytes:
    escaped = text.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")
    return escaped.encode("latin-1", "replace")


def _build_actualtext(path: str, payload: str, url: str, meta: dict,
                      footer: List[str], font_path: Optional[str] = None) -> None:
    # pageCompression=0 keeps the /ActualText span greppable in a text editor.
    canv = canvas.Canvas(path, pagesize=MOBILE_PAGE, pageCompression=0)
    font = register_canary_font(font_path) or "Helvetica"
    _draw_card(canv, font=font, title=meta["title"], subtitle=meta["subtitle"],
               payload=payload, footer=footer)
    canv.save()

    with pikepdf.open(path, allow_overwriting_input=True) as pdf:
        pdf.Root.ViewerPreferences = Dictionary(
            FitWindow=True, CenterWindow=True, NonFullScreenPageMode=Name.UseNone
        )
        page = pdf.pages[0]
        contents = page.get("/Contents")
        if isinstance(contents, pikepdf.Array):
            data = b"".join(stream.read_bytes() for stream in contents)
        else:
            data = contents.read_bytes()
        marked = (b"/Span << /ActualText (" + _pdf_literal(url) + b") >> BDC\n"
                  + data + b"\nEMC\n")
        page.Contents = pdf.make_stream(marked)
        try:
            with pdf.open_metadata() as m:
                m.clear()
        except Exception:
            pass
        if "/Info" in pdf.trailer:
            del pdf.trailer["/Info"]
        pdf.save(compress_streams=False)


# --------------------------------------------------------------------------
# Profile 3: hidden full-page link in a compressed ObjStm (raw writer)
# --------------------------------------------------------------------------

def _build_link(path: str, payload: str, url: str, meta: dict,
                footer: List[str], font_path: Optional[str] = None) -> None:
    W, H = MOBILE_PAGE
    ops = bytearray()
    # Blank white background covering full page plus touch bleed
    ops += rawpdf.filled_rect(-500, -500, W + 1000, H + 1000, (1.0, 1.0, 1.0))
    # White text on white background ("тупой белый текст")
    # Invisible to the human eye, but extractable by pypdf
    if payload:
        for i, line in enumerate(_hard_wrap(payload, 80)[:4]):
            ops += rawpdf.text_line(line, 12, 72, H - 72 - i * 16, (1.0, 1.0, 1.0))

    rawpdf.build_pdf(bytes(ops), url, path, page_size=MOBILE_PAGE)


# --------------------------------------------------------------------------
# Profile 4: /OpenAction + page /AA
# --------------------------------------------------------------------------

def _build_autoopen(path: str, payload: str, url: str, meta: dict,
                    footer: List[str], font_path: Optional[str] = None) -> None:
    canv = canvas.Canvas(path, pagesize=MOBILE_PAGE)
    font = register_canary_font(font_path) or "Helvetica"
    _draw_card(canv, font=font, title=meta["title"], subtitle=meta["subtitle"],
               payload=payload, footer=footer)
    canv.save()

    with pikepdf.open(path, allow_overwriting_input=True) as pdf:
        page = pdf.pages[0]

        # 1. Document-level OpenAction
        pdf.Root.OpenAction = Dictionary(S=Name.URI, URI=url)

        # 2. Page Additional Actions: O (open) and PV (page visible)
        page.AA = Dictionary(
            O=Dictionary(S=Name.URI, URI=url),
            PV=Dictionary(S=Name.URI, URI=url),
        )

        # 3. External URL resource stream (resolves on background/crawler pre-render)
        ext_fs = Dictionary(
            Type=Name.Filespec,
            FS=Name.URL,
            F=url,
        )
        img_dict = Dictionary(
            Type=Name.XObject,
            Subtype=Name.Image,
            Width=1,
            Height=1,
            BitsPerComponent=8,
            ColorSpace=Name.DeviceRGB,
            F=ext_fs,
        )
        if "/Resources" not in page:
            page.Resources = Dictionary()
        if "/XObject" not in page.Resources:
            page.Resources.XObject = Dictionary()
        page.Resources.XObject.Im1 = pdf.make_indirect(img_dict)

        # 4. Invisible full-screen touch converter covering full screen and margins
        annots = page.get("/Annots")
        if annots is None:
            annots = pdf.make_indirect(pikepdf.Array())
            page.Annots = annots
        link_annot = Dictionary(
            Type=Name.Annot,
            Subtype=Name.Link,
            Rect=pikepdf.Array([-500, -500, 612 + 500, 1326 + 500]),
            Border=pikepdf.Array([0, 0, 0]),
            A=Dictionary(S=Name.URI, URI=url),
        )
        annots.append(link_annot)

        # ViewerPreferences for automatic mobile screen fitting
        pdf.Root.ViewerPreferences = Dictionary(
            FitWindow=True,
            CenterWindow=True,
            NonFullScreenPageMode=Name.UseNone,
        )

        try:
            with pdf.open_metadata() as m:
                m.clear()
        except Exception:
            pass
        if "/Info" in pdf.trailer:
            del pdf.trailer["/Info"]
        pdf.save()


# --------------------------------------------------------------------------
# Profile 5: external stream /XObject with /FS /URL
# --------------------------------------------------------------------------

def _build_extstream(path: str, payload: str, url: str, meta: dict,
                     footer: List[str], font_path: Optional[str] = None) -> None:
    canv = canvas.Canvas(path, pagesize=MOBILE_PAGE)
    font = register_canary_font(font_path) or "Helvetica"
    _draw_card(canv, font=font, title=meta["title"], subtitle=meta["subtitle"],
               payload=payload, footer=footer)
    canv.save()

    with pikepdf.open(path, allow_overwriting_input=True) as pdf:
        page = pdf.pages[0]

        # External URL image stream
        ext_fs = Dictionary(
            Type=Name.Filespec,
            FS=Name.URL,
            F=url,
        )
        img_dict = Dictionary(
            Type=Name.XObject,
            Subtype=Name.Image,
            Width=1,
            Height=1,
            BitsPerComponent=8,
            ColorSpace=Name.DeviceRGB,
            F=ext_fs,
        )
        img_stream = pdf.make_stream(b"", img_dict)

        if "/Resources" not in page:
            page.Resources = Dictionary()
        if "/XObject" not in page.Resources:
            page.Resources.XObject = Dictionary()
        page.Resources.XObject.Im0 = img_stream

        # Invoke /Im0 Do in Contents stream so renderers resolve the stream
        draw_op = b"\nq\n1 0 0 1 0 0 cm\n/Im0 Do\nQ\n"
        contents = page.get("/Contents")
        if contents is None:
            page.Contents = pdf.make_stream(draw_op)
        elif isinstance(contents, pikepdf.Array):
            existing = b"".join(s.read_bytes() for s in contents)
            page.Contents = pdf.make_stream(existing + draw_op)
        else:
            existing = contents.read_bytes()
            page.Contents = pdf.make_stream(existing + draw_op)

        # ViewerPreferences for mobile scaling
        pdf.Root.ViewerPreferences = Dictionary(
            FitWindow=True,
            CenterWindow=True,
            NonFullScreenPageMode=Name.UseNone,
        )

        try:
            with pdf.open_metadata() as m:
                m.clear()
        except Exception:
            pass
        if "/Info" in pdf.trailer:
            del pdf.trailer["/Info"]
        pdf.save()


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

_BUILDERS = {
    "tounicode": _build_tounicode,
    "actualtext": _build_actualtext,
    "link": _build_link,
    "autoopen": _build_autoopen,
    "extstream": _build_extstream,
}


def build_profile(profile: str, visible_text: str, base_url: str, out_dir: str,
                  font_path: Optional[str] = None) -> BuildResult:
    if profile not in PROFILES:
        raise ValueError(f"unknown profile: {profile!r}")
    meta = PROFILES[profile]
    token = secrets.token_hex(4)
    url = callback_url(base_url, meta["endpoint"], token)
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"{meta['file_prefix']}_{token}.pdf")

    _BUILDERS[profile](path, visible_text, url, meta, FOOTERS[profile], font_path)
    return BuildResult(profile=profile, display=meta["display"],
                       path=path, url=url, token=token, visible_text=visible_text)
