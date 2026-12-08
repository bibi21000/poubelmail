"""Base class of the provider profiles (one per receiving service)."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, ClassVar

from poubelmail.quality.model import Finding, ScoreCard, Severity

if TYPE_CHECKING:
    from poubelmail.quality.context import MailContext


def _lookup(table: dict[str, object], code: str):
    """Value of ``code`` in ``table``: an exact key first, then the longest ``fnmatch`` pattern."""
    if code in table:
        return table[code]
    matches = [pattern for pattern in table if fnmatchcase(code, pattern)]
    return table[max(matches, key=len)] if matches else None


class Provider:
    """What poubelmail knows about one receiving service.

    A provider never decides *what* is checked: the generic checks do. It decides **how much a
    finding matters to that service** and what to advise, and it may add checks that only make
    sense for it. Subclass it, fill in the class attributes, and register it::

        @register_provider
        class Orange(Provider):
            name = "orange"
            title = "Orange / Wanadoo"
            domains = ("orange.fr", "wanadoo.fr")
            severity_overrides = {"unsubscribe.*": Severity.MAJOR}

    Keys of the override tables are finding codes or ``fnmatch`` patterns (``"dkim.*"``); an
    exact code wins over a pattern, and a longer pattern over a shorter one.
    """

    #: Short identifier, used in the API (``?provider=gmail``).
    name: ClassVar[str] = ""
    title: ClassVar[str] = ""
    #: Recipient domains served by this provider (to tell which cards matter for a message).
    domains: ClassVar[tuple[str, ...]] = ()
    #: Where the provider publishes its requirements.
    docs_url: ClassVar[str] = ""
    #: Static advice shown with the score card.
    guidelines: ClassVar[tuple[str, ...]] = ()
    #: ``code -> severity`` applied to every message.
    severity_overrides: ClassVar[dict[str, Severity]] = {}
    #: ``code -> severity`` applied on top of ``severity_overrides`` to bulk/marketing mail.
    bulk_severity_overrides: ClassVar[dict[str, Severity]] = {}
    #: ``code -> text`` replacing the generic recommendation with a provider-specific one.
    recommendation_overrides: ClassVar[dict[str, str]] = {}
    #: Findings that do not matter to this provider (codes or patterns).
    ignored: ClassVar[tuple[str, ...]] = ()
    #: Largest message accepted by the provider, in bytes (``None``: not checked).
    max_message_size: ClassVar[int | None] = None

    def matches(self, domain: str) -> bool:
        domain = domain.lower()
        return any(domain == d or domain.endswith("." + d) for d in self.domains)

    def adjust(self, finding: Finding, ctx: MailContext) -> Finding | None:
        """Re-weight a generic finding for this provider; ``None`` drops it."""
        if any(fnmatchcase(finding.code, pattern) for pattern in self.ignored):
            return None
        severity = finding.severity
        override = _lookup(self.severity_overrides, finding.code)
        if override is not None:
            severity = Severity(override)
        if ctx.is_bulk:
            bulk = _lookup(self.bulk_severity_overrides, finding.code)
            if bulk is not None:
                severity = Severity(bulk)
        recommendation = _lookup(self.recommendation_overrides, finding.code)
        return dataclasses.replace(
            finding,
            severity=severity,
            recommendation=recommendation or finding.recommendation,
            provider=self.name if (severity != finding.severity or recommendation) else None,
        )

    def checks(self, ctx: MailContext) -> Iterable[Finding]:
        """Extra findings that only exist for this provider.

        The default only enforces ``max_message_size``. When you override this method, call
        ``yield from super().checks(ctx)`` to keep that check.
        """
        if self.max_message_size is not None and len(ctx.raw) > self.max_message_size:
            limit_mb = self.max_message_size / (1024 * 1024)
            yield self.finding(
                "size_limit",
                Severity.CRITICAL,
                f"The message is larger than the {limit_mb:.0f} MB accepted by {self.title}",
                recommendation="Send a link to the files instead of attaching them.",
                category="attachments",
            )

    def finding(
        self,
        code: str,
        severity: Severity,
        title: str,
        detail: str = "",
        recommendation: str = "",
        **kwargs: str,
    ) -> Finding:
        """Build a finding owned by this provider (its code is prefixed with the name)."""
        return Finding(
            f"{self.name}.{code}",
            severity,
            title,
            detail,
            recommendation,
            provider=self.name,
            **kwargs,
        )

    def scorecard(self, findings: list[Finding]) -> ScoreCard:
        return ScoreCard(
            self.name,
            self.title or self.name,
            findings,
            guidelines=list(self.guidelines),
            docs_url=self.docs_url,
        )
