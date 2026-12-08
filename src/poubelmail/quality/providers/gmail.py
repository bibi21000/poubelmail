"""Gmail and Google Workspace.

Sources: https://support.google.com/a/answer/81126 (Email sender guidelines).
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable

from poubelmail.quality.context import MailContext
from poubelmail.quality.model import Finding, Severity
from poubelmail.quality.providers.base import Provider
from poubelmail.quality.registry import register_provider


@register_provider
class Gmail(Provider):
    name = "gmail"
    title = "Gmail / Google Workspace"
    domains = ("gmail.com", "googlemail.com", "google.com")
    docs_url = "https://support.google.com/a/answer/81126"
    guidelines = (
        "All senders: SPF or DKIM, valid forward and reverse DNS (PTR), TLS, RFC 5322 format, "
        "spam rate below 0.3% in Postmaster Tools, never impersonate gmail.com in From.",
        "Bulk senders (more than 5,000 messages a day to Gmail): SPF and DKIM and DMARC, with the "
        "From domain aligned to the SPF or DKIM domain.",
        "Marketing and subscribed mail: one-click unsubscribe (List-Unsubscribe and "
        "List-Unsubscribe-Post) and a visible unsubscribe link.",
        "DKIM keys of at least 1024 bits (2048 recommended); a valid Message-ID on every message; "
        "From, To, Subject and Date appear once; a single address in From.",
    )
    severity_overrides = {
        "headers.message_id.missing": Severity.CRITICAL,
        "headers.duplicate.to": Severity.CRITICAL,
        "headers.duplicate.subject": Severity.CRITICAL,
        "headers.duplicate.date": Severity.CRITICAL,
        "headers.from.multiple_addresses": Severity.CRITICAL,
        "dns.dkim.key_too_short": Severity.CRITICAL,
        # Gmail clips the message above ~102 KB: the end of the message is hidden.
        "size.html_large": Severity.MAJOR,
    }
    bulk_severity_overrides = {
        "auth.dkim.missing": Severity.CRITICAL,
        "dns.spf.missing": Severity.CRITICAL,
        "dns.dmarc.missing": Severity.CRITICAL,
        "unsubscribe.missing_header": Severity.CRITICAL,
        "unsubscribe.missing_one_click": Severity.CRITICAL,
        "unsubscribe.one_click_invalid": Severity.CRITICAL,
        "unsubscribe.one_click_unsigned": Severity.CRITICAL,
        "unsubscribe.missing_link": Severity.MAJOR,
    }
    recommendation_overrides = {
        "size.html_large": "Keep the HTML under 100 KB: Gmail clips larger messages behind a "
        "'View entire message' link, hiding the footer and the unsubscribe link.",
        "unsubscribe.missing_one_click": "Gmail requires one-click unsubscribe for marketing "
        "mail: add 'List-Unsubscribe-Post: List-Unsubscribe=One-Click' and an https URL in "
        "List-Unsubscribe, both signed by DKIM.",
        "html.links.shortener": "Gmail asks for visible, understandable links: replace URL "
        "shorteners with full links on your own domain.",
    }

    def adjust(self, finding: Finding, ctx: MailContext) -> Finding | None:
        adjusted = super().adjust(finding, ctx)
        if (
            adjusted is not None
            and adjusted.code == "headers.from.freemail_domain"
            and ctx.from_domain in ("gmail.com", "googlemail.com")
        ):
            return dataclasses.replace(
                adjusted,
                severity=Severity.CRITICAL,
                provider=self.name,
                detail="Gmail applies a DMARC policy to gmail.com: a message with a gmail.com "
                "From address sent by another server is rejected or sent to the spam folder.",
                recommendation="Send from your own domain (Reply-To can keep the Gmail address).",
            )
        return adjusted

    def checks(self, ctx: MailContext) -> Iterable[Finding]:
        yield from super().checks(ctx)
        if ctx.is_bulk and not ctx.header("Feedback-ID"):
            yield self.finding(
                "feedback_id",
                Severity.MINOR,
                "The Feedback-ID header is missing",
                detail="Gmail Postmaster Tools uses Feedback-ID to report spam rates per campaign.",
                recommendation="Add 'Feedback-ID: campaign:customer:type:your-domain'.",
                category="headers",
                location="Feedback-ID",
            )
