"""A small, forgiving HTML analyser (standard library only) for the HTML checks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

VOID = frozenset(
    [
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
        "basefont",
        "frame",
    ]
)
#: Elements whose end tag may be omitted: leaving them open is valid HTML.
OPTIONAL_END = frozenset(
    [
        "html",
        "head",
        "body",
        "p",
        "li",
        "dt",
        "dd",
        "tr",
        "td",
        "th",
        "thead",
        "tbody",
        "tfoot",
        "option",
        "optgroup",
        "colgroup",
        "caption",
    ]
)
RAW_TEXT = frozenset({"script", "style"})
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|%)?\s*(?:;|$)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|max-height\s*:\s*0(?:px)?\s*(?:;|$)",
    re.IGNORECASE,
)
_COLOR = re.compile(r"(?<![-\w])color\s*:\s*([^;]+)", re.IGNORECASE)
_BACKGROUND = re.compile(r"background(?:-color)?\s*:\s*([^;]+)", re.IGNORECASE)
_WHITE = {"#fff", "#ffffff", "white", "rgb(255,255,255)"}
_WORD = re.compile(r"[^\W\d_]{3,}", re.UNICODE)


@dataclass
class Link:
    href: str
    text: str
    attrs: dict[str, str] = field(default_factory=dict)


@dataclass
class HtmlDocument:
    """What the checks need to know about an HTML body."""

    has_doctype: bool = False
    tags: dict[str, int] = field(default_factory=dict)
    #: ``(tag, attributes)`` of every start tag, in document order.
    elements: list[tuple[str, dict[str, str]]] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    images: list[dict[str, str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    #: The text a reader can see (without scripts, styles, the title and hidden elements).
    visible_text: str = ""
    #: Text inside elements hidden with inline styles, and why.
    hidden_text: list[tuple[str, str]] = field(default_factory=list)
    style_text: str = ""
    size: int = 0

    def count(self, *names: str) -> int:
        return sum(self.tags.get(name, 0) for name in names)

    @property
    def words(self) -> set[str]:
        return {w.lower() for w in _WORD.findall(self.visible_text)}


class _Collector(HTMLParser):
    def __init__(self, doc: HtmlDocument) -> None:
        super().__init__(convert_charrefs=True)
        self.doc = doc
        # (tag, hidden reason or "")
        self.stack: list[tuple[str, str]] = []
        self.visible: list[str] = []
        self.hidden: dict[int, list[str]] = {}
        self.hidden_reasons: dict[int, str] = {}
        self.link: Link | None = None
        self.in_raw = ""
        self.in_title = False

    # -- helpers
    def _hidden_reason(self, tag: str, attrs: dict[str, str]) -> str:
        if "hidden" in attrs and tag not in ("input",):
            return "hidden attribute"
        style = attrs.get("style", "")
        if not style:
            return ""
        if _HIDDEN_STYLE.search(style):
            return "inline style hides the element"
        color, background = _COLOR.search(style), _BACKGROUND.search(style)
        if color and background:
            fore = color.group(1).strip().lower().replace(" ", "")
            back = background.group(1).strip().lower().replace(" ", "")
            if fore == back or (fore in _WHITE and back in _WHITE):
                return "text has the colour of its background"
        return ""

    def _current_hidden(self) -> str:
        for _tag, reason in reversed(self.stack):
            if reason:
                return reason
        return ""

    # -- parser callbacks
    def handle_decl(self, decl: str) -> None:
        if decl.lower().startswith("doctype"):
            self.doc.has_doctype = True

    def handle_starttag(self, tag: str, attrs_list) -> None:
        attrs = {k.lower(): (v or "") for k, v in attrs_list}
        self.doc.tags[tag] = self.doc.tags.get(tag, 0) + 1
        self.doc.elements.append((tag, attrs))
        if tag == "a":
            self.link = Link(attrs.get("href", ""), "", attrs)
            self.doc.links.append(self.link)
        elif tag == "img":
            self.doc.images.append(attrs)
        elif tag == "title":
            self.in_title = True
        if tag in RAW_TEXT:
            self.in_raw = tag
        if tag in VOID:
            return
        self.stack.append((tag, self._hidden_reason(tag, attrs)))

    def handle_startendtag(self, tag: str, attrs_list) -> None:
        # ``<div/>`` is not self-closing in HTML but mail clients treat it so; do not push.
        attrs = {k.lower(): (v or "") for k, v in attrs_list}
        self.doc.tags[tag] = self.doc.tags.get(tag, 0) + 1
        self.doc.elements.append((tag, attrs))
        if tag == "img":
            self.doc.images.append(attrs)
        elif tag == "a":
            self.doc.links.append(Link(attrs.get("href", ""), "", attrs))

    def handle_endtag(self, tag: str) -> None:
        if tag in RAW_TEXT:
            self.in_raw = ""
        if tag == "title":
            self.in_title = False
        if tag == "a":
            self.link = None
        if tag in VOID:
            return
        names = [name for name, _ in self.stack]
        if tag not in names:
            self.doc.problems.append(f"end tag </{tag}> without a start tag")
            return
        while self.stack:
            name, _reason = self.stack.pop()
            if name == tag:
                break
            if name not in OPTIONAL_END:
                self.doc.problems.append(f"<{name}> is not closed")

    def handle_data(self, data: str) -> None:
        if self.in_raw:
            if self.in_raw == "style":
                self.doc.style_text += data
            return
        if self.in_title:
            return
        if self.link is not None:
            self.link.text += data
        reason = self._current_hidden()
        if reason:
            if data.strip():
                self.hidden.setdefault(len(self.stack), []).append(data.strip())
                self.hidden_reasons[len(self.stack)] = reason
            return
        self.visible.append(data)

    def finish(self) -> None:
        for name, _reason in self.stack:
            if name not in OPTIONAL_END:
                self.doc.problems.append(f"<{name}> is not closed")
        self.doc.visible_text = re.sub(r"\s+", " ", " ".join(self.visible)).strip()
        for depth, chunks in self.hidden.items():
            self.doc.hidden_text.append((" ".join(chunks), self.hidden_reasons[depth]))


def parse_html(markup: str) -> HtmlDocument:
    """Analyse an HTML body. Never raises."""
    doc = HtmlDocument(size=len(markup.encode("utf-8", "replace")))
    collector = _Collector(doc)
    try:
        collector.feed(markup)
        collector.close()
    except Exception as exc:  # pragma: no cover - HTMLParser is very tolerant
        doc.problems.append(f"the HTML could not be parsed: {exc}")
    collector.finish()
    return doc


def url_host(url: str) -> str:
    """The lower-case host of an URL (``""`` when there is none)."""
    try:
        return (urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        return ""
