"""PDF export of messages: headers, text, HTML, raw source, attachments and quality reports.

The module only formats data that the web layer already produces (``detail_dict`` and
``QualityReport.to_dict``), so it knows nothing about storage or analysis. Several messages
give one PDF: a summary page with links, then one chapter per message. ``reportlab`` is an
optional dependency (``pip install poubelmail[pdf]``).
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import textwrap
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from poubelmail.mailparse import AttachmentData

try:  # pragma: no cover - exercised through available()
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (
        BaseDocTemplate,
        Frame,
        Image,
        KeepTogether,
        PageBreak,
        PageTemplate,
        Paragraph,
        Preformatted,
        Spacer,
        Table,
        TableStyle,
    )
    from reportlab.platypus.flowables import Flowable

    _HAS_REPORTLAB = True
except ImportError:  # pragma: no cover
    _HAS_REPORTLAB = False
    # The module must stay importable without reportlab (it is imported by the server and by
    # the reply service): the classes below only need a base class, nothing is drawn.
    BaseDocTemplate = Flowable = object  # type: ignore[assignment,misc]
    mm = 1.0

#: Parts of a message that can be put in the PDF (the summary of each message is always there).
SECTIONS = ("headers", "text", "html", "attachments", "quality", "raw")
#: Largest raw message printed in full; the rest is cut (the .eml download has everything).
DEFAULT_RAW_LIMIT = 256 * 1024
#: Attachments are previewed up to these sizes.
IMAGE_PREVIEW_LIMIT = 3 * 1024 * 1024
TEXT_PREVIEW_LIMIT = 32 * 1024
IMAGE_TYPES = ("image/png", "image/jpeg", "image/jpg", "image/gif")
TEXT_TYPES = ("application/json", "application/xml", "application/javascript", "message/rfc822")

FONT_DIR_ENV = "POUBELMAIL_PDF_FONT_DIR"
_FONT_DIRS = (
    "/usr/share/fonts/truetype/dejavu",
    "/usr/share/fonts/dejavu",
    "/usr/share/fonts/TTF",
    "/usr/share/fonts/dejavu-sans-fonts",
    "/usr/local/share/fonts",
    "/Library/Fonts",
    "/System/Library/Fonts/Supplemental",
    "C:/Windows/Fonts",
)

SEVERITY_COLORS = {
    "critical": "#b00020",
    "major": "#d9480f",
    "minor": "#b7791f",
    "info": "#5b6b7f",
}
CHECK_MARKS = {
    "success": ("\u2713", "SUCCESS", "#2b8a3e"),
    "fail": ("\u2717", "FAIL", "#c92a2a"),
    "error": ("\u2717", "ERROR", "#a61e4d"),
    "skipped": ("-", "SKIPPED", "#6b7280"),
}
GRADE_COLORS = {
    "A": "#2b8a3e",
    "B": "#5c940d",
    "C": "#b7791f",
    "D": "#d9480f",
    "E": "#c92a2a",
    "F": "#a61e4d",
}


class PdfUnavailableError(RuntimeError):
    """``reportlab`` is not installed."""


def available() -> bool:
    """Whether the PDF export can be used (``reportlab`` is installed)."""
    return _HAS_REPORTLAB


@dataclass
class PdfEntry:
    """One message of the PDF."""

    #: ``web.detail_dict`` of the message (summary, headers, bodies, raw source).
    detail: dict[str, Any]
    #: ``QualityReport.to_dict`` of the message, ``None`` when it was not analysed.
    quality: dict[str, Any] | None = None
    attachments: Sequence[AttachmentData] = field(default_factory=tuple)


@dataclass(frozen=True)
class PdfOptions:
    """What goes into the PDF."""

    sections: frozenset[str] = frozenset(SECTIONS)
    raw_limit: int = DEFAULT_RAW_LIMIT
    title: str = ""


def parse_sections(value: str | None) -> frozenset[str]:
    """Parse a comma separated ``sections`` value. Raises ``ValueError`` on unknown names."""
    if value is None or not value.strip() or value.strip().lower() == "all":
        return frozenset(SECTIONS)
    names = {n.strip().lower() for n in value.split(",") if n.strip()}
    unknown = sorted(names - set(SECTIONS))
    if unknown:
        raise ValueError(
            f"unknown PDF section(s): {', '.join(unknown)} (expected: {', '.join(SECTIONS)})"
        )
    return frozenset(names)


# --------------------------------------------------------------------------- fonts


@dataclass
class _Fonts:
    regular: str
    bold: str
    italic: str
    mono: str
    mono_bold: str
    #: ``None``: every character is supported (never the case for the core fonts).
    glyphs: dict[str, set[int]]


_fonts_cache: list[_Fonts] = []


def _find(directories: Iterable[Path], names: Sequence[str]) -> Path | None:
    for directory in directories:
        for name in names:
            candidate = directory / name
            if candidate.is_file():
                return candidate
    return None


def _register(name: str, path: Path) -> set[int] | None:
    font = TTFont(name, str(path))
    pdfmetrics.registerFont(font)
    return set(font.face.charToGlyph)


def _load_fonts() -> _Fonts:
    """DejaVu when installed (wide Unicode coverage), else the Vera fonts shipped by reportlab."""
    if _fonts_cache:
        return _fonts_cache[0]
    directories = [Path(p) for p in (os.environ.get(FONT_DIR_ENV),) if p]
    directories += [Path(p) for p in _FONT_DIRS]
    glyphs: dict[str, set[int]] = {}
    fonts: _Fonts | None = None
    try:
        sans = _find(directories, ("DejaVuSans.ttf",))
        if sans is not None:
            base = sans.parent
            # fonts-dejavu-core has no oblique: the missing styles reuse the regular font.
            files = {
                "PM-Sans": ("DejaVuSans.ttf", "PM-Sans"),
                "PM-Sans-Bold": ("DejaVuSans-Bold.ttf", "PM-Sans"),
                "PM-Sans-Italic": ("DejaVuSans-Oblique.ttf", "PM-Sans"),
                "PM-Mono": ("DejaVuSansMono.ttf", "PM-Mono"),
                "PM-Mono-Bold": ("DejaVuSansMono-Bold.ttf", "PM-Mono"),
            }
            if (base / "DejaVuSansMono.ttf").is_file():
                names: dict[str, str] = {}
                for name, (file, fallback) in files.items():
                    if (base / file).is_file():
                        codes = _register(name, base / file)
                        glyphs[name] = codes if codes is not None else set()
                        names[name] = name
                    else:
                        names[name] = fallback
                fonts = _Fonts(
                    names["PM-Sans"],
                    names["PM-Sans-Bold"],
                    names["PM-Sans-Italic"],
                    names["PM-Mono"],
                    names["PM-Mono-Bold"],
                    glyphs,
                )
    except Exception:  # a broken font file must not break the export
        fonts = None
    if fonts is None:
        try:
            import reportlab

            vera = Path(reportlab.__file__).parent / "fonts"
            variants = {
                "PM-Sans": "Vera.ttf",
                "PM-Sans-Bold": "VeraBd.ttf",
                "PM-Sans-Italic": "VeraIt.ttf",
            }
            for name, file in variants.items():
                codes = _register(name, vera / file)
                glyphs[name] = codes if codes is not None else set()
            # No monospaced font in reportlab's bundle: Courier covers the Latin-1 range only.
            fonts = _Fonts(
                "PM-Sans", "PM-Sans-Bold", "PM-Sans-Italic", "Courier", "Courier-Bold", glyphs
            )
        except Exception:  # pragma: no cover - reportlab always ships Vera
            fonts = _Fonts(
                "Helvetica",
                "Helvetica-Bold",
                "Helvetica-Oblique",
                "Courier",
                "Courier-Bold",
                glyphs,
            )
    if fonts.mono == "Courier":
        glyphs["Courier"] = set(range(32, 127)) | set(range(160, 256))
    if fonts.regular == "Helvetica":
        glyphs["Helvetica"] = set(range(32, 127)) | set(range(160, 256))
        glyphs["Helvetica-Bold"] = glyphs["Helvetica"]
        glyphs["Helvetica-Oblique"] = glyphs["Helvetica"]
    if fonts.regular == "PM-Sans":
        pdfmetrics.registerFontFamily(
            "PM-Sans",
            normal=fonts.regular,
            bold=fonts.bold,
            italic=fonts.italic,
            boldItalic=fonts.bold,
        )
    _fonts_cache.append(fonts)
    return fonts


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\ufeff]")


def _clean(text: Any, font: str, fonts: _Fonts) -> str:
    """Make ``text`` printable with ``font``: no control characters, no missing glyph."""
    value = "" if text is None else str(text)
    value = _CONTROL.sub("", value.replace("\r\n", "\n").replace("\r", "\n"))
    value = value.replace("\t", "    ")
    codes = fonts.glyphs.get(font)
    if codes is None:
        return value
    return "".join(c if c == "\n" or ord(c) in codes else "?" for c in value)


# --------------------------------------------------------------------------- layout helpers


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _wrap_lines(text: str, font: str, size: float, width: float, *, words: bool = False) -> str:
    """Wrap ``text`` so that no line is wider than ``width`` points.

    Lines are cut at any character (faithful for sources) or, with ``words``, at spaces.
    """
    char_width = pdfmetrics.stringWidth("M", font, size) or size * 0.6
    columns = max(10, int(width / char_width))
    lines: list[str] = []
    for line in text.split("\n"):
        if len(line) <= columns:
            lines.append(line)
        elif words:
            lines.extend(
                textwrap.wrap(
                    line,
                    columns,
                    break_long_words=True,
                    break_on_hyphens=False,
                    replace_whitespace=False,
                    drop_whitespace=False,
                )
                or [""]
            )
        else:
            lines.extend(line[i : i + columns] for i in range(0, len(line), columns))
    return "\n".join(lines)


def _anchor(entry_index: int) -> str:
    return f"msg{entry_index}"


class _Bookmark(Flowable):  # type: ignore[misc]
    """Invisible flowable: a named destination and an entry in the PDF outline."""

    def __init__(self, key: str, title: str, level: int) -> None:
        super().__init__()
        self.key, self.title, self.level = key, title, level
        self.width = self.height = 0

    def wrap(self, _w: float, _h: float) -> tuple[float, float]:
        return 0, 0

    def draw(self) -> None:
        self.canv.bookmarkPage(self.key)
        self.canv.addOutlineEntry(
            self.title[:120], self.key, level=self.level, closed=self.level > 0
        )


class _Doc(BaseDocTemplate):  # type: ignore[misc]
    def __init__(self, buffer: io.BytesIO, title: str, footer: str, fonts: _Fonts) -> None:
        super().__init__(
            buffer,
            pagesize=A4,
            leftMargin=16 * mm,
            rightMargin=16 * mm,
            topMargin=16 * mm,
            bottomMargin=18 * mm,
            title=title,
            author="poubelmail",
            creator="poubelmail",
        )
        self.footer = footer
        self.fonts = fonts
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body")
        self.addPageTemplates([PageTemplate(id="all", frames=[frame], onPage=self._decorate)])

    def _decorate(self, canvas: Any, doc: Any) -> None:
        canvas.saveState()
        canvas.setFont(self.fonts.regular, 7.5)
        canvas.setFillColor(colors.HexColor("#6b7280"))
        canvas.drawString(self.leftMargin, 10 * mm, self.footer)
        canvas.drawRightString(A4[0] - self.rightMargin, 10 * mm, f"page {doc.page}")
        canvas.restoreState()


class _Styles:
    def __init__(self, fonts: _Fonts) -> None:
        def style(name: str, **kw: Any) -> ParagraphStyle:
            base = {"fontName": fonts.regular, "fontSize": 9, "leading": 12, "alignment": TA_LEFT}
            base.update(kw)
            return ParagraphStyle(name, **base)

        self.fonts = fonts
        self.title = style("title", fontName=fonts.bold, fontSize=20, leading=24, spaceAfter=4)
        self.h1 = style(
            "h1",
            fontName=fonts.bold,
            fontSize=15,
            leading=19,
            spaceAfter=3,
            textColor=colors.HexColor("#111827"),
        )
        self.h2 = style(
            "h2",
            fontName=fonts.bold,
            fontSize=11.5,
            leading=15,
            spaceBefore=10,
            spaceAfter=4,
            textColor=colors.HexColor("#1d4ed8"),
        )
        self.h3 = style(
            "h3", fontName=fonts.bold, fontSize=10, leading=13, spaceBefore=6, spaceAfter=2
        )
        self.body = style("body")
        self.small = style("small", fontSize=8, leading=10.5, textColor=colors.HexColor("#4b5563"))
        self.meta = style("meta", fontSize=8.5, leading=11, textColor=colors.HexColor("#374151"))
        self.cell = style("cell", fontSize=8.5, leading=11)
        self.cell_bold = style("cellb", fontName=fonts.bold, fontSize=8.5, leading=11)
        self.mono = style("mono", fontName=fonts.mono, fontSize=7.5, leading=9.2)
        self.note = style(
            "note",
            fontName=fonts.italic,
            fontSize=8,
            leading=10.5,
            textColor=colors.HexColor("#6b7280"),
        )


# --------------------------------------------------------------------------- builder


class _Builder:
    def __init__(self, options: PdfOptions, fonts: _Fonts, width: float) -> None:
        self.options = options
        self.fonts = fonts
        self.styles = _Styles(fonts)
        self.width = width

    # text -> flowables
    def clean(self, text: Any, font: str | None = None) -> str:
        return _clean(text, font or self.fonts.regular, self.fonts)

    def para(self, text: Any, style: ParagraphStyle | None = None) -> Any:
        value = _escape(self.clean(text)).replace("\n", "<br/>")
        return Paragraph(value, style or self.styles.body)

    def markup(self, text: str, style: ParagraphStyle | None = None) -> Any:
        """A paragraph from markup that is already escaped and cleaned."""
        return Paragraph(text, style or self.styles.body)

    def mono_block(self, text: str, size: float = 7.5, *, words: bool = False) -> Any:
        """A monospaced block with a grey background that can split across pages."""
        font = self.fonts.mono
        cleaned = self.clean(text, font)
        wrapped = _wrap_lines(cleaned, font, size, self.width - 10, words=words)
        style = ParagraphStyle(
            "pre",
            parent=self.styles.mono,
            fontSize=size,
            leading=size * 1.22,
            backColor=colors.HexColor("#f3f4f6"),
            borderColor=colors.HexColor("#d1d5db"),
            borderWidth=0.4,
            borderPadding=3,
            leftIndent=3,
            rightIndent=3,
            spaceBefore=3,
            spaceAfter=3,
        )
        return Preformatted(wrapped, style, maxLineLength=None, dedent=0)

    def badge(self, label: str, color: str) -> str:
        return f'<font color="{color}"><b>{_escape(self.clean(label, self.fonts.bold))}</b></font>'

    def kv_table(self, rows: list[tuple[str, Any]], key_width: float = 32 * mm) -> Any:
        data = [
            [self.para(k, self.styles.cell_bold), self.para(v, self.styles.cell)] for k, v in rows
        ]
        table = Table(data, colWidths=[key_width, self.width - key_width])
        table.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e7eb")),
                    ("TOPPADDING", (0, 0), (-1, -1), 2),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                    ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ]
            )
        )
        return table

    # ------------------------------------------------------------------ sections

    def summary_page(self, entries: Sequence[PdfEntry], generated_at: datetime) -> list[Any]:
        s = self.styles
        story: list[Any] = [
            _Bookmark("summary", "Summary", 0),
            self.para(self.options.title or f"{len(entries)} messages", s.title),
            self.para(
                f"{len(entries)} message(s) · generated {generated_at:%Y-%m-%d %H:%M UTC} "
                "by poubelmail",
                s.meta,
            ),
            Spacer(1, 8),
        ]
        head = [self.para(h, s.cell_bold) for h in ("#", "Subject", "From", "Received", "Quality")]
        rows: list[list[Any]] = [head]
        for i, entry in enumerate(entries, 1):
            d = entry.detail
            q = entry.quality
            quality = self.para("-", s.cell)
            if q:
                color = GRADE_COLORS.get(q["grade"], "#374151")
                quality = self.markup(self.badge(f"{q['grade']} {q['score']}", color), s.cell)
            subject = self.clean(d.get("subject") or "(no subject)", self.fonts.regular)
            link = f'<a href="#{_anchor(i)}" color="#1d4ed8">{_escape(subject)}</a>'
            rows.append(
                [
                    self.para(i, s.cell),
                    self.markup(link, s.cell),
                    self.para(d.get("from") or d.get("mail_from") or "<>", s.cell),
                    self.para(_fmt_date(d.get("received_at")), s.cell),
                    quality,
                ]
            )
        table = Table(
            rows,
            colWidths=[8 * mm, self.width * 0.36, self.width * 0.28, 33 * mm, 16 * mm],
            repeatRows=1,
        )
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e7eb")),
                    ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
                ]
            )
        )
        story.append(table)
        return story

    def message(self, index: int, entry: PdfEntry, *, chapter: bool) -> list[Any]:
        s = self.styles
        d = entry.detail
        sections = self.options.sections
        subject = d.get("subject") or "(no subject)"
        story: list[Any] = [
            _Bookmark(
                _anchor(index),
                f"{index}. {self.clean(subject)}" if chapter else self.clean(subject),
                0,
            )
        ]
        story.append(self.markup(f'<a name="{_anchor(index)}"/>', s.small))
        story.append(self.para(subject, s.title if not chapter else s.h1))
        rows: list[tuple[str, Any]] = [
            ("From", d.get("from") or d.get("mail_from") or "<>"),
            ("To", d.get("to") or d.get("rcpt_to") or ""),
            ("Received", _fmt_date(d.get("received_at"))),
            ("Mailbox", d.get("box")),
            ("Message id", d.get("id")),
            ("Size", f"{d.get('size', 0)} bytes"),
            ("Envelope", f"{d.get('mail_from') or '<>'} → {', '.join(d.get('rcpt_tos') or [])}"),
        ]
        if d.get("kind") == "rejected":
            rows.append(("Rejected", f"{d.get('smtp_code') or ''} {d.get('smtp_reply') or ''}"))
        q = entry.quality
        if q:
            rows.append(
                (
                    "Quality",
                    f"{q['grade']} {q['score']}/100 (worst provider: "
                    f"{q['lowest_score']}) — {q['verdict']}",
                )
            )
        story.append(self.kv_table(rows))
        if d.get("kind") == "rejected":
            story.append(
                self.para("Rejected at the SMTP level: the record has no content.", s.note)
            )
            return story
        if "headers" in sections:
            story += self.headers_section(d)
        if "text" in sections:
            story += self.text_section(d)
        if "html" in sections:
            story += self.html_section(d)
        if "attachments" in sections:
            story += self.attachments_section(d, entry.attachments)
        if "quality" in sections and q:
            story += self.quality_section(q)
        if "raw" in sections:
            story += self.raw_section(d)
        return story

    def headers_section(self, d: dict[str, Any]) -> list[Any]:
        s = self.styles
        story: list[Any] = [self.para("Headers", s.h2)]
        headers = d.get("headers") or []
        if not headers:
            return [*story, self.para("No header.", s.note)]
        rows = [[self.para(h["name"], s.cell_bold), self.para(h["value"], s.cell)] for h in headers]
        table = Table(rows, colWidths=[38 * mm, self.width - 38 * mm], repeatRows=0)
        table.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e7eb")),
                    ("TOPPADDING", (0, 0), (-1, -1), 1.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ]
            )
        )
        return [*story, table]

    def text_section(self, d: dict[str, Any]) -> list[Any]:
        story: list[Any] = [self.para("Text part", self.styles.h2)]
        text = d.get("text") or ""
        if not text.strip():
            return [*story, self.para("No text part.", self.styles.note)]
        return [*story, self.mono_block(text, 8, words=True)]

    def html_section(self, d: dict[str, Any]) -> list[Any]:
        story: list[Any] = [self.para("HTML part (source)", self.styles.h2)]
        html = d.get("html") or ""
        if not html.strip():
            return [*story, self.para("No HTML part.", self.styles.note)]
        return [*story, self.mono_block(html, 7.2)]

    def attachments_section(
        self, d: dict[str, Any], attachments: Sequence[AttachmentData]
    ) -> list[Any]:
        s = self.styles
        story: list[Any] = [self.para(f"Attachments ({len(d.get('attachments') or [])})", s.h2)]
        if not attachments:
            return [*story, self.para("No attachment.", s.note)]
        head = [self.para(h, s.cell_bold) for h in ("#", "File name", "Type", "Size", "SHA-256")]
        rows: list[list[Any]] = [head]
        for a in attachments:
            digest = hashlib.sha256(a.data).hexdigest()
            rows.append(
                [
                    self.para(a.index, s.cell),
                    self.para(a.filename, s.cell),
                    self.para(a.content_type, s.cell),
                    self.para(f"{a.size} bytes", s.cell),
                    self.para(digest[:16] + "…", s.cell),
                ]
            )
        table = Table(
            rows,
            colWidths=[8 * mm, self.width * 0.34, self.width * 0.24, 24 * mm, None],
            repeatRows=1,
        )
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e7eb")),
                ]
            )
        )
        story.append(table)
        for a in attachments:
            story += self.attachment_preview(a)
        return story

    def attachment_preview(self, a: AttachmentData) -> list[Any]:
        s = self.styles
        kind = a.content_type.lower()
        title = self.para(f"{a.filename} — {a.content_type}, {a.size} bytes", s.h3)
        if kind in IMAGE_TYPES and a.size <= IMAGE_PREVIEW_LIMIT:
            try:
                reader = ImageReader(io.BytesIO(a.data))
                iw, ih = reader.getSize()
                scale = min(1.0, self.width / iw, (110 * mm) / ih)
                image = Image(io.BytesIO(a.data), width=iw * scale, height=ih * scale)
                return [KeepTogether([title, image])]
            except Exception:
                return [title, self.para("(the image could not be decoded)", s.note)]
        if kind.startswith("text/") or kind in TEXT_TYPES:
            text = a.data[:TEXT_PREVIEW_LIMIT].decode("utf-8", "replace")
            story = [title, self.mono_block(text, 7.2, words=True)]
            if a.size > TEXT_PREVIEW_LIMIT:
                story.append(
                    self.para(f"(preview limited to the first {TEXT_PREVIEW_LIMIT} bytes)", s.note)
                )
            return story
        return []

    def raw_section(self, d: dict[str, Any]) -> list[Any]:
        s = self.styles
        story: list[Any] = [self.para("Raw message", s.h2)]
        raw = d.get("raw") or ""
        limit = self.options.raw_limit
        truncated = limit > 0 and len(raw) > limit
        if truncated:
            raw = raw[:limit]
        story.append(self.mono_block(raw, 7))
        if truncated:
            story.append(
                self.para(
                    f"Raw message cut after {limit} characters (full size: {d.get('size')} bytes). "
                    "Download the .eml file to get everything.",
                    s.note,
                )
            )
        return story

    def quality_section(self, q: dict[str, Any]) -> list[Any]:
        s = self.styles
        story: list[Any] = [self.para("Quality report", s.h2)]
        story.append(
            self.kv_table(
                [
                    ("Score", f"{q['score']}/100 — grade {q['grade']} — {q['verdict']}"),
                    ("Worst provider", f"{q['lowest_score']}/100"),
                    ("Mail type", f"{q['mail_type']} (requested: {q['mail_type_requested']})"),
                    ("DNS checks", "on" if q.get("dns") else "off"),
                    (
                        "Recipients' providers",
                        ", ".join(q.get("recipient_providers") or []) or "none",
                    ),
                    (
                        "Checks",
                        f"{q.get('checks_run', 0)} run, {len(q.get('checks_disabled') or [])} "
                        f"disabled, {len(q.get('checks_failed') or {})} failed",
                    ),
                ]
            )
        )
        cards = [("Any server (generic)", q)] + [
            (card.get("title") or name, card) for name, card in (q.get("providers") or {}).items()
        ]
        for title, card in cards:
            story += self.score_card(title, card)
        if q.get("checks"):
            story += self.checks_table(q["checks"], q.get("checks_summary") or {})
            return story
        failed = q.get("checks_failed") or {}
        if failed:
            story.append(self.para("Checks that failed", s.h3))
            story += [self.para(f"{code}: {err}", s.small) for code, err in failed.items()]
        if q.get("checks_disabled"):
            story.append(self.para("Checks not run (disabled by the settings)", s.h3))
            story.append(self.para(", ".join(q["checks_disabled"]), s.small))
        return story

    def tick(self, status: str) -> str:
        """The marker of a check result: a tick or a cross when the font has it, plus a word."""
        glyph, word, color = CHECK_MARKS.get(status, ("?", status.upper(), "#374151"))
        if self.clean(glyph, self.fonts.bold) != glyph:
            glyph = ""
        return self.badge(f"{glyph} {word}".strip(), color)

    def checks_table(self, checks: list[dict[str, Any]], summary: dict[str, int]) -> list[Any]:
        """The complete list of the checks, each with a success / fail marker."""
        s = self.styles
        counts = ", ".join(
            f"{summary.get(status, 0)} {word}"
            for status, word in (
                ("success", "success"),
                ("fail", "fail"),
                ("error", "error"),
                ("skipped", "skipped"),
            )
        )
        story: list[Any] = [
            self.para("All the checks", s.h3),
            self.para(
                f"{len(checks)} checks: {counts}. A check fails when it reports at least one "
                "minor or worse finding; info remarks count as success. Skipped checks are "
                "disabled by the settings or by the section of the mailbox.",
                s.small,
            ),
        ]
        rows: list[list[Any]] = [
            [
                self.para("Result", s.cell_bold),
                self.para("Check", s.cell_bold),
                self.para("Findings", s.cell_bold),
            ]
        ]
        for c in checks:
            title = (
                f"<b>{_escape(self.clean(c['id'], self.fonts.bold))}</b> "
                f'<font size="7" color="#6b7280">{_escape(self.clean(c["section"]))} · '
                f"{_escape(self.clean(c['category']))}</font><br/>"
                f"{_escape(self.clean(c['description']))}"
            )
            if c.get("error"):
                title += f'<br/><font color="#a61e4d">{_escape(self.clean(c["error"]))}</font>'
            codes = c.get("codes") or []
            if codes:
                color = SEVERITY_COLORS.get(c.get("severity") or "info", "#374151")
                found = (
                    f'<font size="7" color="{color}">{_escape(self.clean(", ".join(codes)))}</font>'
                )
            else:
                found = ""
            rows.append(
                [
                    self.markup(self.tick(c["status"]), s.cell),
                    self.markup(title, s.cell),
                    self.markup(found, s.cell),
                ]
            )
        table = Table(
            rows, colWidths=[27 * mm, self.width - 27 * mm - 52 * mm, 52 * mm], repeatRows=1
        )
        style = [
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f4f6")),
            ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e7eb")),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ]
        for i, c in enumerate(checks, start=1):
            if c["status"] in ("fail", "error"):
                style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fff5f5")))
            elif c["status"] == "skipped":
                style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f9fafb")))
        table.setStyle(TableStyle(style))
        story.append(table)
        return story

    def score_card(self, title: str, card: dict[str, Any]) -> list[Any]:
        s = self.styles
        grade = card.get("grade", "")
        counts = ", ".join(f"{n} {label}" for label, n in (card.get("counts") or {}).items())
        label = f"{grade} {card.get('score')}/100"
        head = self.markup(
            f"{_escape(self.clean(title, self.fonts.bold))} — "
            f"{self.badge(label, GRADE_COLORS.get(grade, '#374151'))}",
            s.h3,
        )
        story: list[Any] = [
            KeepTogether(
                [
                    head,
                    self.para(
                        f"{card.get('verdict', '')}" + (f" · {counts}" if counts else ""), s.small
                    ),
                ]
            )
        ]
        findings = card.get("findings") or []
        if not findings:
            story.append(self.para("Nothing to report.", s.note))
        else:
            rows: list[list[Any]] = [
                [self.para("Severity", s.cell_bold), self.para("Finding", s.cell_bold)]
            ]
            for f in findings:
                color = SEVERITY_COLORS.get(f["severity"], "#374151")
                parts = [f"<b>{_escape(self.clean(f['title'], self.fonts.bold))}</b>"]
                where = f"{f['code']}" + (f" · {f['location']}" if f.get("location") else "")
                parts.append(f'<font size="7" color="#6b7280">{_escape(self.clean(where))}</font>')
                if f.get("detail"):
                    parts.append(_escape(self.clean(f["detail"])).replace("\n", "<br/>"))
                if f.get("recommendation"):
                    parts.append(
                        f'<font color="#1d4ed8">→ {_escape(self.clean(f["recommendation"]))}</font>'
                    )
                rows.append(
                    [
                        self.markup(self.badge(f["severity"], color), s.cell),
                        self.markup("<br/>".join(parts), s.cell),
                    ]
                )
            table = Table(rows, colWidths=[19 * mm, self.width - 19 * mm], repeatRows=1)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e7eb")),
                        ("TOPPADDING", (0, 0), (-1, -1), 2),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                    ]
                )
            )
            story.append(table)
        recs = card.get("recommendations") or []
        if recs:
            story.append(self.para("Recommendations", s.h3))
            for r in recs:
                color = SEVERITY_COLORS.get(r["severity"], "#374151")
                story.append(
                    self.markup(
                        f"• {self.badge(r['severity'], color)} {_escape(self.clean(r['text']))}",
                        s.cell,
                    )
                )
        guidelines = card.get("guidelines") or []
        if guidelines:
            story.append(self.para("Provider guidelines", s.h3))
            story += [self.para(f"• {g}", s.small) for g in guidelines]
            if card.get("docs_url"):
                story.append(self.para(f"Source: {card['docs_url']}", s.small))
        return story


def _fmt_date(value: Any) -> str:
    if not value:
        return ""
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    return parsed.strftime("%Y-%m-%d %H:%M:%S %z").strip()


# --------------------------------------------------------------------------- entry point


def build_pdf(
    entries: Sequence[PdfEntry],
    *,
    options: PdfOptions | None = None,
    generated_at: datetime | None = None,
) -> bytes:
    """Render ``entries`` as one PDF document and return its bytes.

    One entry gives the message alone; several give a summary page and one chapter each.
    Raises :class:`PdfUnavailableError` when ``reportlab`` is missing.
    """
    if not _HAS_REPORTLAB:
        raise PdfUnavailableError(
            "the PDF export needs the 'pdf' extra: pip install 'poubelmail[pdf]' (reportlab)"
        )
    if not entries:
        raise ValueError("no message to export")
    options = options or PdfOptions()
    generated_at = generated_at or datetime.now(timezone.utc)
    fonts = _load_fonts()
    buffer = io.BytesIO()
    first = entries[0].detail
    title = options.title or (
        first.get("subject") or "(no subject)" if len(entries) == 1 else f"{len(entries)} messages"
    )
    clean_title = _clean(title, fonts.regular, fonts)
    doc = _Doc(buffer, clean_title, f"poubelmail — {clean_title[:90]}", fonts)
    builder = _Builder(options, fonts, doc.width)
    story: list[Any] = []
    if len(entries) > 1:
        story += builder.summary_page(entries, generated_at)
    for index, entry in enumerate(entries, 1):
        if story:
            story.append(PageBreak())
        story += builder.message(index, entry, chapter=len(entries) > 1)
    doc.build(story)
    return buffer.getvalue()
