"""Unsubscribe checks for bulk mail (RFC 2369, RFC 8058, Gmail/Yahoo sender rules)."""

from __future__ import annotations

import re
from collections.abc import Iterator

from poubelmail.quality.checks.auth import dkim_signatures
from poubelmail.quality.context import MailContext
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "unsubscribe"
_URIS = re.compile(r"<([^<>]*)>")
_UNSUB_TEXT = re.compile(
    r"unsubscribe|opt[- ]?out|d[ée]sabonn|d[ée]sinscri|se d[ée]sabonner", re.IGNORECASE
)


@check("unsubscribe.bulk", category=CAT, description="List-Unsubscribe and one-click unsubscribe")
def unsubscribe(ctx: MailContext) -> Iterator[F]:
    """List-Unsubscribe and one-click unsubscribe (RFC 2369, RFC 8058) for bulk mail."""
    header = ctx.header("List-Unsubscribe")
    post = ctx.header("List-Unsubscribe-Post")
    if ctx.requested_mail_type == "auto":
        if ctx.is_bulk:
            yield F(
                "unsubscribe.detected_bulk", S.INFO, "The message was treated as bulk mail",
                detail="It " + " and ".join(ctx.bulk_signals) + ". Bulk senders must offer a "
                "one-click unsubscribe; use type=transactional to analyse it as one-to-one mail.",
            )  # fmt: skip
        else:
            yield F(
                "unsubscribe.detected_transactional", S.INFO,
                "The message was treated as transactional (one-to-one) mail",
                detail="No bulk signal was found. Marketing or newsletters must be analysed "
                "with type=bulk: they need List-Unsubscribe headers.",
            )  # fmt: skip
    if not ctx.is_bulk:
        return
    if not header:
        yield F(
            "unsubscribe.missing_header", S.MAJOR, "The List-Unsubscribe header is missing",
            detail="Gmail, Yahoo and Outlook.com require it for bulk and marketing mail.",
            recommendation="Add 'List-Unsubscribe: <https://example.com/unsubscribe/token>, "
            "<mailto:unsubscribe@example.com>'.",
            location="List-Unsubscribe",
        )  # fmt: skip
    else:
        uris = _URIS.findall(header)
        if not uris or any(
            not u.lower().startswith(("mailto:", "http://", "https://")) for u in uris
        ):
            yield F(
                "unsubscribe.invalid_header", S.MAJOR, "The List-Unsubscribe header is malformed",
                detail=header[:120],
                recommendation="Use URIs in angle brackets: <https://...>, <mailto:...>.",
                location="List-Unsubscribe",
            )  # fmt: skip
        elif all(u.lower().startswith("http://") for u in uris):
            yield F(
                "unsubscribe.insecure_url", S.MINOR, "The unsubscribe URL is not https",
                recommendation="Use an https:// unsubscribe URL.",
                location="List-Unsubscribe",
            )  # fmt: skip
        https = any(u.lower().startswith("https://") for u in uris)
        if post is None:
            yield F(
                "unsubscribe.missing_one_click", S.MAJOR,
                "One-click unsubscribe is not supported (List-Unsubscribe-Post is missing)",
                detail="Gmail and Yahoo require RFC 8058 one-click unsubscribe from bulk senders.",
                recommendation="Add 'List-Unsubscribe-Post: List-Unsubscribe=One-Click' and an "
                "https URL in List-Unsubscribe that accepts a POST.",
                location="List-Unsubscribe-Post",
            )  # fmt: skip
        else:
            if post.strip().lower() != "list-unsubscribe=one-click" or not https:
                yield F(
                    "unsubscribe.one_click_invalid", S.MAJOR, "One-click unsubscribe is invalid",
                    detail="The value must be exactly 'List-Unsubscribe=One-Click' and "
                    "List-Unsubscribe must contain an https URL.",
                    recommendation="Fix List-Unsubscribe-Post and give an https unsubscribe URL.",
                    location="List-Unsubscribe-Post",
                )  # fmt: skip
            covered = any(
                {"list-unsubscribe", "list-unsubscribe-post"} <= set(s.signed_headers)
                for s in dkim_signatures(ctx)
            )
            if not covered:
                yield F(
                    "unsubscribe.one_click_unsigned", S.MAJOR,
                    "The one-click headers are not covered by a DKIM signature",
                    detail="RFC 8058 requires List-Unsubscribe and List-Unsubscribe-Post to be "
                    "signed, otherwise receivers ignore them.",
                    recommendation="Add both headers to the h= tag of the DKIM signature.",
                    location="DKIM-Signature",
                )  # fmt: skip
    visible_link = _UNSUB_TEXT.search(ctx.text) or any(
        _UNSUB_TEXT.search(f"{link.text} {link.href}") for link in ctx.html_doc.links
    )
    if not visible_link:
        yield F(
            "unsubscribe.missing_link", S.MINOR, "The body has no visible unsubscribe link",
            detail="Gmail, Yahoo and Apple ask for a clearly visible unsubscribe link in the body.",
            recommendation="Add an unsubscribe link in the footer of the message.",
        )  # fmt: skip
