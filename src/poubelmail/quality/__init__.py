"""Quality analysis of e-mail messages: will it end up in the recipient's spam folder?

:func:`analyze` runs a set of checks (headers, authentication, MIME structure, HTML, links,
attachments, unsubscribe...) and returns a :class:`QualityReport` with a score out of 100, the
list of problems and recommendations, and the same for every provider profile (Gmail, iCloud,
Outlook.com, Yahoo...). Checks and providers are plugins: see :mod:`poubelmail.quality.registry`.
"""

from poubelmail.quality.context import MailContext
from poubelmail.quality.dns import DnsLookupError, DnsPythonResolver, Resolver
from poubelmail.quality.engine import UnknownProviderError, analyze, ensure_plugins
from poubelmail.quality.model import (
    CheckResult,
    Finding,
    QualityReport,
    Recommendation,
    ScoreCard,
    Severity,
    compute_score,
    grade_for,
)
from poubelmail.quality.providers.base import Provider
from poubelmail.quality.registry import (
    SECTIONS,
    Check,
    Registry,
    check,
    default_registry,
    register_provider,
)
from poubelmail.quality.settings import QualitySettings

__all__ = [
    "SECTIONS",
    "Check",
    "CheckResult",
    "DnsLookupError",
    "DnsPythonResolver",
    "Finding",
    "MailContext",
    "Provider",
    "QualityReport",
    "QualitySettings",
    "Recommendation",
    "Registry",
    "Resolver",
    "ScoreCard",
    "Severity",
    "UnknownProviderError",
    "analyze",
    "check",
    "compute_score",
    "default_registry",
    "ensure_plugins",
    "grade_for",
    "register_provider",
]
