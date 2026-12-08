"""Checks of the attachments and of the size of the message."""

from __future__ import annotations

import mimetypes
import posixpath
from collections.abc import Iterator

from poubelmail.quality.checks._common import human_size
from poubelmail.quality.context import MailContext
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "attachments"

EXECUTABLE_EXTENSIONS = frozenset(
    [
        ".exe",
        ".scr",
        ".bat",
        ".cmd",
        ".com",
        ".pif",
        ".js",
        ".jse",
        ".vbs",
        ".vbe",
        ".wsf",
        ".wsh",
        ".ps1",
        ".psm1",
        ".jar",
        ".msi",
        ".msp",
        ".lnk",
        ".hta",
        ".cpl",
        ".reg",
        ".dll",
        ".apk",
        ".app",
        ".iso",
        ".img",
        ".vhd",
        ".sh",
        ".bin",
        ".gadget",
        ".inf",
        ".scf",
        ".chm",
    ]
)
MACRO_EXTENSIONS = frozenset(
    [".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppam", ".sldm", ".xlsb"]
)
ARCHIVE_EXTENSIONS = frozenset(
    [".zip", ".rar", ".7z", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".cab", ".ace", ".arj"]
)
WEB_EXTENSIONS = frozenset([".html", ".htm", ".xhtml", ".svg", ".shtml", ".mht", ".mhtml"])
DOCUMENT_EXTENSIONS = frozenset(
    [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".csv"]
)

LARGE_MESSAGE = 10 * 1024 * 1024
MAX_MESSAGE = 25 * 1024 * 1024
LARGE_HTML = 100 * 1024


def _extensions(filename: str) -> list[str]:
    parts = posixpath.basename(filename.strip()).lower().split(".")[1:]
    return ["." + p for p in parts if p]


@check("attachments.files", category=CAT, description="Dangerous or suspicious attachments")
def attachments(ctx: MailContext) -> Iterator[F]:
    """Dangerous or suspicious attachments."""
    files = ctx.parsed.attachments
    if not files:
        return
    if len(files) > 10:
        yield F(
            "attachments.too_many", S.MINOR, f"The message has {len(files)} attachments",
            recommendation="Send fewer attachments, or share links to the files.",
        )  # fmt: skip
    if not ctx.visible_text:
        yield F(
            "attachments.no_body_text", S.MAJOR, "The message carries attachments but no text",
            detail="Attachment-only messages are a typical malware and phishing format.",
            recommendation="Explain in the body what the attachment is and why it is sent.",
        )  # fmt: skip
    for item in files:
        extensions = _extensions(item.filename)
        last = extensions[-1] if extensions else ""
        where = item.filename
        if not item.data:
            yield F(
                "attachments.empty", S.MINOR, f"The attachment {item.filename!r} is empty",
                recommendation="Do not attach empty files.", location=where,
            )  # fmt: skip
        if last in EXECUTABLE_EXTENSIONS or item.data[:2] == b"MZ":
            yield F(
                "attachments.executable", S.CRITICAL,
                f"The attachment {item.filename!r} is an executable file",
                detail="Gmail, Outlook.com, Yahoo and iCloud block executable attachments "
                "(even inside archives); such messages are rejected or quarantined.",
                recommendation="Never send executables: share a download link instead.",
                location=where,
            )  # fmt: skip
        elif (
            len(extensions) >= 2
            and extensions[-2] in DOCUMENT_EXTENSIONS
            and last not in (DOCUMENT_EXTENSIONS | {""})
        ):
            yield F(
                "attachments.double_extension", S.CRITICAL,
                f"The attachment {item.filename!r} has a misleading double extension",
                detail="'invoice.pdf.zip'-style names are used to disguise dangerous files.",
                recommendation="Give attachments a single, honest extension.",
                location=where,
            )  # fmt: skip
        elif last in MACRO_EXTENSIONS:
            yield F(
                "attachments.macro_document", S.MAJOR,
                f"The attachment {item.filename!r} is a macro-enabled Office document",
                detail="Macro documents are blocked by default by Microsoft and by most gateways.",
                recommendation="Send the document without macros (.docx, .xlsx, .pdf).",
                location=where,
            )  # fmt: skip
        elif last in WEB_EXTENSIONS:
            yield F(
                "attachments.web_document", S.MAJOR,
                f"The attachment {item.filename!r} is an HTML/SVG file",
                detail="HTML attachments are the main phishing vector and are usually quarantined.",
                recommendation="Send a PDF, or a link to a page.", location=where,
            )  # fmt: skip
        elif last in ARCHIVE_EXTENSIONS:
            yield F(
                "attachments.archive", S.MINOR, f"The attachment {item.filename!r} is an archive",
                detail="Archives cannot be scanned by every gateway and are often held back.",
                recommendation="Attach the files themselves when they are few and small.",
                location=where,
            )  # fmt: skip
        guessed, _ = mimetypes.guess_type(item.filename)
        if item.content_type == "application/octet-stream" and guessed not in (
            None,
            item.content_type,
        ):
            yield F(
                "attachments.generic_type", S.MINOR,
                f"The attachment {item.filename!r} is typed application/octet-stream",
                detail=f"Its extension says {guessed}.",
                recommendation="Declare the real content type of attachments.",
                location=where,
            )  # fmt: skip


@check("size.message", category=CAT, description="Size of the whole message and of its HTML part")
def sizes(ctx: MailContext) -> Iterator[F]:
    """Size of the whole message and of its HTML part."""
    size = len(ctx.raw)
    if size > MAX_MESSAGE:
        yield F(
            "size.too_large", S.CRITICAL, f"The message is {human_size(size)}",
            detail="Above 25 MB most providers refuse the message (iCloud already stops at 20 MB).",
            recommendation="Send a link to the files instead of attaching them.",
        )  # fmt: skip
    elif size > LARGE_MESSAGE:
        yield F(
            "size.large", S.MINOR, f"The message is {human_size(size)}",
            detail="Many company gateways refuse messages above 10 MB.",
            recommendation="Keep messages under a few MB; link to large files.",
        )  # fmt: skip
    html_size = len(ctx.html.encode("utf-8", "replace"))
    if html_size > LARGE_HTML:
        yield F(
            "size.html_large", S.MINOR, f"The HTML part is {human_size(html_size)}",
            detail="Gmail clips messages whose HTML exceeds about 102 KB ('[Message clipped]'): "
            "the end (and the unsubscribe link) is hidden.",
            recommendation="Keep the HTML under 100 KB: remove unused CSS, simplify tables.",
        )  # fmt: skip
