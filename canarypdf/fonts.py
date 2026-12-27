"""TrueType font discovery.

Profile 1 needs a genuinely embedded TTF: reportlab only emits a /ToUnicode
CMap (the structure we hijack) for subsetted TrueType fonts, never for the
built-in Type1 base-14 fonts such as Helvetica.
"""
from __future__ import annotations

import os
from typing import List, Optional

from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

CANARY_FONT_NAME = "CanarySans"

def _build_ttf_candidates() -> List[str]:
    home = os.path.expanduser("~")
    candidates = [
        # macOS
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Supplemental/Georgia.ttf",
        "/System/Library/Fonts/Supplemental/Times New Roman.ttf",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
        "/Library/Fonts/Arial.ttf",
        os.path.join(home, "Library", "Fonts", "Arial.ttf"),
        # Linux / BSD
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
        os.path.join(home, ".fonts", "DejaVuSans.ttf"),
        os.path.join(home, ".local", "share", "fonts", "DejaVuSans.ttf"),
        # Android (Termux)
        "/data/data/com.termux/files/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/data/data/com.termux/files/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    # Windows
    windir = os.environ.get("WINDIR", r"C:\Windows")
    candidates.extend([
        os.path.join(windir, "Fonts", "arial.ttf"),
        os.path.join(windir, "Fonts", "segoeui.ttf"),
        os.path.join(windir, "Fonts", "calibri.ttf"),
    ])
    localappdata = os.environ.get("LOCALAPPDATA", "")
    if localappdata:
        candidates.append(os.path.join(localappdata, "Microsoft", "Windows", "Fonts", "arial.ttf"))
    return candidates


_TTF_CANDIDATES: List[str] = _build_ttf_candidates()

_found_font: Optional[str] = None


def find_ttf(explicit: Optional[str] = None) -> Optional[str]:
    global _found_font
    if _found_font:
        return _found_font
    for path in ([explicit] if explicit else []) + _TTF_CANDIDATES:
        if path and os.path.isfile(path):
            _found_font = path
            return path
    return None


def register_canary_font(explicit: Optional[str] = None) -> Optional[str]:
    """Register the first loadable TTF; returns the reportlab font name or None."""
    global _found_font
    candidates: List[str] = []
    if explicit:
        candidates.append(explicit)
    if _found_font:
        candidates.append(_found_font)
    candidates.extend(_TTF_CANDIDATES)
    for path in candidates:
        if not path or not os.path.isfile(path):
            continue
        try:
            pdfmetrics.registerFont(TTFont(CANARY_FONT_NAME, path))
        except Exception:
            continue
        _found_font = path
        return CANARY_FONT_NAME
    return None
