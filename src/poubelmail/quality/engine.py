"""The analysis itself: run the checks, then score the result for each provider."""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Iterable

from poubelmail.quality.context import MailContext
from poubelmail.quality.dns import Resolver
from poubelmail.quality.model import CheckResult, Finding, QualityReport, ScoreCard, Severity
from poubelmail.quality.registry import Check, Registry, default_registry, load_builtin_plugins
from poubelmail.quality.settings import QualitySettings

log = logging.getLogger("poubelmail.quality")

_entry_points_loaded = False


def ensure_plugins(registry: Registry | None = None) -> Registry:
    """Load the built-in checks and providers, then the entry-point plugins (once)."""
    global _entry_points_loaded
    load_builtin_plugins()
    if registry is None or registry is default_registry:
        if not _entry_points_loaded:
            _entry_points_loaded = True
            default_registry.load_entry_points()
        return default_registry
    return registry


class UnknownProviderError(ValueError):
    """A requested provider is not registered."""


def analyze(
    raw: bytes,
    *,
    mail_from: str = "",
    rcpt_tos: Iterable[str] = (),
    received_at: float | None = None,
    mail_type: str = "auto",
    providers: Iterable[str] | None = None,
    dns: Resolver | None = None,
    now: float | None = None,
    registry: Registry | None = None,
    settings: QualitySettings | None = None,
) -> QualityReport:
    """Analyse a raw message and return its :class:`QualityReport`.

    :param raw: the message, as received (RFC 5322, CRLF line endings).
    :param mail_from: the envelope sender (``MAIL FROM``).
    :param rcpt_tos: the envelope recipients.
    :param mail_type: ``"transactional"``, ``"bulk"``, or ``"auto"`` to guess it.
    :param providers: names of the providers to score for (default: all the registered ones).
    :param dns: a resolver enabling the SPF / DMARC / DKIM-key / MX / PTR checks.
    :param settings: per-user options: disabled checks, ignored findings, severity overrides.
    :raises UnknownProviderError: a requested provider does not exist.
    """
    registry = ensure_plugins(registry)
    settings = settings or QualitySettings()
    selected = list(registry.providers) if providers is None else list(dict.fromkeys(providers))
    unknown = [name for name in selected if name not in registry.providers]
    if unknown:
        raise UnknownProviderError(
            f"unknown provider(s): {', '.join(unknown)} "
            f"(available: {', '.join(sorted(registry.providers)) or 'none'})"
        )
    ctx = MailContext(
        raw,
        mail_from=mail_from,
        rcpt_tos=rcpt_tos,
        received_at=received_at,
        mail_type=mail_type,
        dns=dns,
        now=now,
    )
    report = QualityReport(
        overall=ScoreCard("generic", "Any mail server"),
        mail_type=ctx.mail_type,
        mail_type_requested=mail_type,
        dns_enabled=dns is not None,
    )
    generic: list[Finding] = []
    for check in registry.checks.values():
        if not settings.check_enabled(check.id, check.section):
            report.checks_disabled.append(check.id)
            report.checks.append(_result(check, "skipped"))
            continue
        report.checks_run += 1
        try:
            found = list(check.func(ctx) or ())
        except Exception as exc:  # a broken check must never break the analysis
            log.warning("quality check %s failed: %r", check.id, exc)
            report.checks_failed[check.id] = repr(exc)
            report.checks.append(_result(check, "error", error=repr(exc)))
            continue
        found = [
            f if f.category else dataclasses.replace(f, category=check.category) for f in found
        ]
        generic.extend(found)
        kept = settings.apply(found)
        worst = max((f.severity for f in kept), default=None)
        report.checks.append(
            _result(
                check,
                "fail" if worst is not None and worst >= Severity.MINOR else "success",
                severity=worst,
                codes=tuple(dict.fromkeys(f.code for f in kept)),
            )
        )
    generic = settings.apply(generic)
    report.overall.findings = generic
    for name in selected:
        provider = registry.providers[name]
        adjusted = settings.apply(
            [a for f in generic if (a := provider.adjust(f, ctx)) is not None]
        )
        try:
            extra = [
                f if f.category else dataclasses.replace(f, category="provider")
                for f in provider.checks(ctx)
            ]
        except Exception as exc:
            log.warning("quality provider %s failed: %r", name, exc)
            report.checks_failed[f"provider.{name}"] = repr(exc)
            extra = []
        report.providers[name] = provider.scorecard(adjusted + settings.apply(extra))
    report.recipient_providers = [
        name
        for name in selected
        if any(registry.providers[name].matches(d) for d in ctx.recipient_domains)
    ]
    return report


def _result(
    check: Check,
    status: str,
    *,
    severity: Severity | None = None,
    codes: tuple[str, ...] = (),
    error: str = "",
) -> CheckResult:
    return CheckResult(
        id=check.id,
        category=check.category,
        section=check.section,
        description=check.description,
        status=status,
        severity=severity,
        codes=codes,
        error=error,
    )
