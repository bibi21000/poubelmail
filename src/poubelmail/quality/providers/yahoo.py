"""Yahoo Mail and AOL.

Sources: https://senders.yahooinc.com/best-practices
"""

from __future__ import annotations

from poubelmail.quality.model import Severity
from poubelmail.quality.providers.base import Provider
from poubelmail.quality.registry import register_provider


@register_provider
class Yahoo(Provider):
    name = "yahoo"
    title = "Yahoo Mail / AOL"
    domains = (
        "yahoo.com",
        "yahoo.fr",
        "yahoo.co.uk",
        "yahoo.de",
        "yahoo.es",
        "yahoo.it",
        "ymail.com",
        "rocketmail.com",
        "aol.com",
        "aol.fr",
        "aol.co.uk",
    )
    docs_url = "https://senders.yahooinc.com/best-practices"
    guidelines = (
        "All senders: SPF or DKIM, valid forward and reverse DNS, RFC 5321/5322 compliance, spam "
        "rate under 0.3%.",
        "Bulk senders: SPF and DKIM, a DMARC policy (at least p=none) that passes, with the "
        "From domain aligned to the SPF or DKIM domain (relaxed alignment is fine).",
        "Marketing mail: a working List-Unsubscribe header with one-click support (RFC 8058 "
        "POST highly recommended, mailto accepted), a visible unsubscribe link, unsubscribes "
        "honoured within 2 days.",
        "DKIM keys of at least 1024 bits; use ARC when you forward mail.",
    )
    bulk_severity_overrides = {
        "auth.dkim.missing": Severity.CRITICAL,
        "dns.spf.missing": Severity.CRITICAL,
        "dns.dmarc.missing": Severity.CRITICAL,
        "unsubscribe.missing_header": Severity.CRITICAL,
        "unsubscribe.missing_link": Severity.MAJOR,
        "dns.dmarc.no_reports": Severity.MINOR,
    }
    recommendation_overrides = {
        "unsubscribe.missing_one_click": "Yahoo wants one-click unsubscribe for marketing mail: "
        "add 'List-Unsubscribe-Post: List-Unsubscribe=One-Click' (RFC 8058), signed by DKIM, "
        "and honour unsubscribes within 2 days.",
        "dns.dmarc.no_reports": "Yahoo strongly recommends the rua= tag of DMARC to receive "
        "aggregate reports.",
    }
