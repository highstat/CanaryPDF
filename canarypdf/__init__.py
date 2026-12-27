"""CanaryPDF - build split-view and canary-test PDFs and watch callbacks live.

A local test bench for exploring how PDF viewers, clipboards, link previewers
and text parsers handle the gap between what a page renders and what it
extracts. Intended for authorized security testing and education only.
"""
from __future__ import annotations

__version__ = "1.2.0"

PROFILES = {
    "tounicode": {
        "display": "ToUnicode",
        "endpoint": "tounicode",
        "title": "Profile 1 - ToUnicode Split-View",
        "subtitle": ("Glyph outlines draw the visible text, but the embedded /ToUnicode "
                     "CMap tells copy/paste and text parsers a different story."),
        "file_prefix": "canary_tounicode",
    },
    "actualtext": {
        "display": "ActualText",
        "endpoint": "actualtext",
        "title": "Profile 2 - /ActualText Override",
        "subtitle": ("The whole page sits inside a marked-content /Span whose /ActualText "
                     "replaces the visible text for extractors that honor it."),
        "file_prefix": "canary_actualtext",
    },
    "link": {
        "display": "Link-Tap",
        "endpoint": "link-tap",
        "title": "Profile 3 - Hidden Link-Tap",
        "subtitle": ("A transparent full-page link annotation, packed hex-encoded inside a "
                     "Flate-compressed object stream, invisible to naive byte scans."),
        "file_prefix": "canary_link",
    },
    "autoopen": {
        "display": "Auto-Open",
        "endpoint": "auto-open",
        "title": "Profile 4 - Auto-Open Canary",
        "subtitle": ("Document-level /OpenAction plus a page /AA /O trigger with a /URI "
                     "action - the deliberately loud, easily-detected control profile."),
        "file_prefix": "canary_autoopen",
    },
    "extstream": {
        "display": "Remote-Resource",
        "endpoint": "extstream",
        "title": "Profile 5 - Remote Resource Stream",
        "subtitle": ("An external image stream /XObject with an /FS /URL filespec, "
                     "drawn via /Im0 Do on page render without any /OpenAction or /URI tags."),
        "file_prefix": "canary_extstream",
    },
}

PROFILE_ORDER = ["tounicode", "actualtext", "link", "autoopen", "extstream"]

ENDPOINT_TO_PROFILE = {meta["endpoint"]: key for key, meta in PROFILES.items()}

DEFAULT_VISIBLE_TEXT = "Access Code: 9481-DEMO-KEY"
DEFAULT_PORT = 8000
DEFAULT_WEB_PORT = 8080
DEFAULT_OUT_DIR = "canary-output"

CANARY_ASCII_LOGO = r"""
  ____                             ____  ____  _____
 / ___|__ _ _ __   __ _ _ __ _   _|  _ \|  _ \|  ___|
| |   / _` | '_ \ / _` | '__| | | | |_) | | | | |_
| |__| (_| | | | | (_| | |  | |_| |  __/| |_| |  _|
 \____\__,_|_| |_|\__,_|_|   \__, |_|   |____/|_|
                             |___/             v1.2.0
""".strip("\n")

PDF_CANARY_METHODS = [
    {"key": "extstream", "display": "1. Remote Resource Stream", "summary": "Фоновая подгрузка ресурса (/XObject /Image /FS /URL без клика)"},
    {"key": "link", "display": "2. Hidden Link-Tap", "summary": "Клик или тап по странице (полноэкранная ссылка /Link)"},
    {"key": "autoopen", "display": "3. Auto-Open Canary", "summary": "Открытие документа (/OpenAction и /AA URI триггер)"},
    {"key": "tounicode", "display": "4. ToUnicode Split-View", "summary": "Копирование текста (подмена символов в CMap шрифта)"},
    {"key": "actualtext", "display": "5. ActualText Override", "summary": "Извлечение парсерами (/ActualText marked-content)"},
    {"key": "all", "display": "6. Все методы (Full Test Pack)", "summary": "Собрать все 5 профилей сразу"},
]


