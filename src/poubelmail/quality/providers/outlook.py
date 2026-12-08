"""Outlook.com, Hotmail, Live and MSN (Microsoft consumer mail).

Sources: https://support.microsoft.com/en-us/outlook/fix-ndr-error-550-5-7-515-in-outlook-com
"""

from __future__ import annotations

from poubelmail.quality.model import Severity
from poubelmail.quality.providers.base import Provider
from poubelmail.quality.registry import register_provider


@register_provider
class Outlook(Provider):
    name = "outlook"
    title = "Outlook.com / Hotmail / Live"
    domains = (
        "outlook.com",
        "outlook.fr",
        "hotmail.com",
        "hotmail.fr",
        "live.com",
        "live.fr",
        "msn.com",
    )
    docs_url = (
        "https://support.microsoft.com/en-us/outlook/fix-ndr-error-550-5-7-515-in-outlook-com"
    )
    guidelines = (
        "High-volume senders (5,000 messages or more to Microsoft consumer services from the same "
        "5322.From domain): SPF and DKIM must pass, and a DMARC record must exist and pass.",
        "At least one of SPF or DKIM must align with the 5322.From domain "
        "(the Return-Path domain for SPF, the signing domain for DKIM).",
        "Messages that fail are rejected with '550 5.7.515 Access denied'.",
        "All senders: SPF or DKIM, valid forward and reverse DNS, RFC 5321/5322 compliance, spam "
        "complaints under 0.3%.",
    )
    bulk_severity_overrides = {
        "auth.dkim.missing": Severity.CRITICAL,
        "dns.spf.missing": Severity.CRITICAL,
        "dns.dmarc.missing": Severity.CRITICAL,
        # DKIM must pass for high-volume senders: SPF alignment alone is not enough.
        "auth.alignment.spf_only": Severity.MAJOR,
    }
    recommendation_overrides = {
        "dns.dmarc.missing": "Outlook.com rejects high-volume senders without DMARC (550 5.7.515): "
        "publish at least 'v=DMARC1; p=none' on _dmarc.<your domain>.",
        "auth.alignment.none": "Outlook.com needs SPF or DKIM aligned with the From domain: sign "
        "with DKIM using your From domain and use an envelope sender on that domain.",
    }
