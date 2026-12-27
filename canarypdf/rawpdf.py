"""Minimal hand-rolled PDF writer used by Profile 3.

Why hand-rolled? Two guarantees that high-level libraries quietly undo:

* the /Link annotation's /URI is written as a *hex string* (``<68747470...>``),
  so no plaintext URL exists anywhere in the raw file bytes;
* the annotation and its action live inside a FlateDecode-compressed /ObjStm,
  so even the object structure is invisible to naive string scans.

Objects inside an /ObjStm can only be addressed by a PDF 1.5+ cross-reference
*stream* (classic xref tables have no "compressed object" entry type), so this
writer emits one: W [1 4 2] fields, type-2 entries for the hidden objects.
"""
from __future__ import annotations

import hashlib
import zlib
from typing import Tuple


def escape_pdf_string(text: str) -> str:
    return "".join("\\" + ch if ch in "\\()" else ch for ch in text)


def _winansi(text: str) -> str:
    # Helvetica is paired with /WinAnsiEncoding in build_pdf(). Keeping the
    # text in the Windows-1252 range makes accents and punctuation round-trip
    # through both the viewer and text extractors.
    return text.encode("cp1252", "replace").decode("cp1252")


def text_line(text: str, size: float, x: float, y: float,
              rgb: Tuple[float, float, float] = (0, 0, 0)) -> bytes:
    r, g, b = rgb
    return (
        f"q {r:.3f} {g:.3f} {b:.3f} rg BT /F1 {size:g} Tf {x:g} {y:g} Td "
        f"({escape_pdf_string(_winansi(text))}) Tj ET Q\n"
    ).encode("cp1252")


def filled_rect(x: float, y: float, w: float, h: float,
                rgb: Tuple[float, float, float]) -> bytes:
    r, g, b = rgb
    return f"q {r:.3f} {g:.3f} {b:.3f} rg {x:g} {y:g} {w:g} {h:g} re f Q\n".encode("latin-1")


def stroked_rect(x: float, y: float, w: float, h: float,
                 fill: Tuple[float, float, float],
                 stroke: Tuple[float, float, float],
                 line_width: float = 1.2) -> bytes:
    fr, fg, fb = fill
    sr, sg, sb = stroke
    return (
        f"q {line_width:g} w {sr:.3f} {sg:.3f} {sb:.3f} RG {fr:.3f} {fg:.3f} {fb:.3f} rg "
        f"{x:g} {y:g} {w:g} {h:g} re B Q\n"
    ).encode("latin-1")


def build_pdf(content: bytes, url: str, out_path: str,
              page_size: Tuple[float, float] = (612.0, 1326.0)) -> None:
    """Write a one-page PDF whose only interactive element is a full-page
    transparent /Link annotation hidden inside a compressed /ObjStm."""
    W, H = page_size
    uri_hex = url.encode("ascii").hex().upper()

    # Oversized touch rectangle [-500, -500, W+500, H+500] covers full screen & margins
    annot = (
        f"<< /Type /Annot /Subtype /Link /Rect [-500 -500 {W+500:g} {H+500:g}] "
        f"/Border [0 0 0] /F 4 /A 8 0 R >>"
    ).encode("ascii")
    action = b"<< /S /URI /URI <" + uri_hex.encode("ascii") + b"> >>"

    # /ObjStm payload: whitespace-separated "objnum offset" header pairs,
    # then the object bodies; /First = offset where the first body starts and
    # each offset is relative to that position. The second offset must point
    # at the action dictionary, not at zero.
    action_offset = len(annot) + 1
    header = f"7 0 8 {action_offset}\n".encode("ascii")
    first = len(header)
    objstm = header + annot + b"\n" + action
    compressed = zlib.compress(objstm, 9)

    page = (
        f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {W:g} {H:g}] "
        f"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [7 0 R] >>"
    ).encode("ascii")

    fid = hashlib.md5(url.encode("utf-8")).hexdigest().upper()

    out = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}

    def emit(num: int, body: bytes) -> None:
        offsets[num] = len(out)
        out.extend(f"{num} 0 obj\n".encode("ascii") + body + b"\nendobj\n")

    catalog = (
        f"<< /Type /Catalog /Pages 2 0 R "
        f"/OpenAction [3 0 R /FitH {H:g}] "
        f"/ViewerPreferences << /FitWindow true /CenterWindow true /NonFullScreenPageMode /UseNone >> >>"
    ).encode("ascii")
    emit(1, catalog)
    emit(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    emit(3, page)
    emit(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
            b"/Encoding /WinAnsiEncoding >>")
    emit(5, b"<< /Length " + str(len(content)).encode("ascii")
         + b" >>\nstream\n" + content + b"\nendstream")
    emit(6, (f"<< /Type /ObjStm /N 2 /First {first} /Length {len(compressed)} "
             f"/Filter /FlateDecode >>").encode("ascii")
         + b"\nstream\n" + compressed + b"\nendstream")

    # Cross-reference stream: 7 bytes per entry, W [1 4 2] big-endian fields.
    entries = bytearray()

    def entry(kind: int, field2: int, field3: int) -> None:
        entries.append(kind)
        entries.extend(field2.to_bytes(4, "big"))
        entries.extend(field3.to_bytes(2, "big"))

    xref_offset = len(out)
    entry(0, 0, 0)                    # object 0: free-list head
    for num in range(1, 7):           # objects 1-6: regular, byte-offset addressed
        entry(1, offsets[num], 0)
    entry(2, 6, 0)                    # object 7: inside ObjStm 6 at index 0
    entry(2, 6, 1)                    # object 8: inside ObjStm 6 at index 1
    entry(1, xref_offset, 0)          # object 9: this xref stream itself

    xref_dict = (
        f"<< /Type /XRef /Size 10 /W [1 4 2] /Root 1 0 R /Length {len(entries)} "
        f"/ID [<{fid}><{fid}>] >>"
    ).encode("ascii")
    out += b"9 0 obj\n" + xref_dict + b"\nstream\n" + bytes(entries) + b"\nendstream\nendobj\n"
    out += f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")

    with open(out_path, "wb") as handle:
        handle.write(bytes(out))
