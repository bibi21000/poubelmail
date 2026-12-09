"""Apple iCloud Mail.

Sources: https://support.apple.com/102322 (Postmaster information for iCloud Mail),
https://support.apple.com/102198 (message size).
"""

from __future__ import annotations

from poubelmail.quality.model import Severity
from poubelmail.quality.providers.base import Provider
from poubelmail.quality.registry import register_provider


@register_provider
class ICloud(Provider):
    name = "icloud"
    title = "Apple iCloud Mail"
    domains = ("icloud.com", "me.com", "mac.com")
    docs_url = "https://support.apple.com/102322"
    max_message_size = 20 * 1024 * 1024
    guidelines = (
        "Comply with RFC 5321 and RFC 5322; publish reverse DNS for your sending IPs.",
        "Authenticate with SPF and DKIM, and publish a DMARC policy for the sending domain.",
        "Bulk mail: only to recipients who subscribed, with an unsubscribe link the recipient can "
        "use immediately; add ARC headers when you forward mail.",
        "Use consistent sending IPs, domains and From name; separate marketing from transactional.",
        "Messages (sent or received) are limited to 20 MB.",
    )
    severity_overrides = {
        "dns.ptr.missing": Severity.MAJOR,
        "dns.ptr.mismatch": Severity.MAJOR,
    }
    bulk_severity_overrides = {
        "auth.dkim.missing": Severity.CRITICAL,
        "dns.spf.missing": Severity.CRITICAL,
        "dns.dmarc.missing": Severity.CRITICAL,
        "dns.ptr.missing": Severity.CRITICAL,
        "dns.ptr.mismatch": Severity.CRITICAL,
        "unsubscribe.link.missing": Severity.MAJOR,
        # Apple asks for an unsubscribe *link*; the headers are not part of its guidelines.
        "unsubscribe.missing_header": Severity.MINOR,
        "unsubscribe.missing_one_click": Severity.MINOR,
        "unsubscribe.one_click_unsigned": Severity.MINOR,
    }
    recommendation_overrides = {
        "dns.ptr.missing": "iCloud requires reverse DNS for your sending IPs: ask your hosting "
        "provider to publish a PTR record that matches your domain.",
        "unsubscribe.link.missing": "iCloud requires an unsubscribe link the recipient can use "
        "immediately: add a visible link in the footer.",
    }
