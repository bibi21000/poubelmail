"""Data model of the quality analysis: findings, scoring and reports.

The score is deliberately severe. It starts at 100 and every finding removes points according to
its severity; on top of that, the worst severity found puts a ceiling on the score, so a message
with a single critical problem can never get a good grade whatever the rest looks like.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Severity(enum.IntEnum):
    """How much a finding hurts the deliverability of a message."""

    INFO = 0  #: nothing to fix, but worth knowing (never costs points)
    MINOR = 1  #: a weak signal; a few of them add up
    MAJOR = 2  #: a strong spam signal, or a recommendation of the big mailbox providers
    CRITICAL = 3  #: the message will probably be rejected or sent to the spam folder

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        try:
            return cls[str(value).strip().upper()]
        except KeyError:
            raise ValueError(
                f"invalid severity {value!r} (expected: {', '.join(s.label for s in cls)})"
            ) from None


#: Points removed from the score by one finding of each severity.
PENALTIES: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.MINOR: 4,
    Severity.MAJOR: 12,
    Severity.CRITICAL: 30,
}

MAX_SCORE = 100


def score_ceiling(counts: dict[Severity, int]) -> int:
    """The highest score allowed by the worst problems found."""
    if counts.get(Severity.CRITICAL):
        return 40
    majors = counts.get(Severity.MAJOR, 0)
    if majors >= 3:
        return 64
    if majors:
        return 79
    return MAX_SCORE


def count_by_severity(findings: list[Finding]) -> dict[Severity, int]:
    counts = dict.fromkeys(Severity, 0)
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def compute_score(findings: list[Finding]) -> int:
    """Score of a list of findings: 100 minus the penalties, capped by the worst severity."""
    counts = count_by_severity(findings)
    penalty = sum(PENALTIES[severity] * n for severity, n in counts.items())
    return max(0, min(MAX_SCORE - penalty, score_ceiling(counts)))


#: ``(minimum score, grade, verdict)``, best first.
GRADES: tuple[tuple[int, str, str], ...] = (
    (95, "A", "excellent: nothing to report"),
    (85, "B", "good: should reach the inbox, a few improvements are possible"),
    (70, "C", "fair: there is a real risk of landing in the spam folder"),
    (50, "D", "poor: likely to be filtered as spam"),
    (0, "F", "bad: will probably be rejected or sent to the spam folder"),
)


def grade_for(score: int) -> tuple[str, str]:
    """Return the ``(grade, verdict)`` of a score."""
    for minimum, grade, verdict in GRADES:
        if score >= minimum:
            return grade, verdict
    return GRADES[-1][1], GRADES[-1][2]  # pragma: no cover - the last threshold is 0


@dataclass(frozen=True)
class Finding:
    """A problem (or a remark) about a message.

    ``code`` is a stable identifier (``"headers.message_id.missing"``): providers and the API
    refer to findings by code. ``category`` is filled in by the engine from the check that
    produced the finding when the check leaves it empty.
    """

    code: str
    severity: Severity
    title: str
    detail: str = ""
    recommendation: str = ""
    category: str = ""
    location: str = ""
    #: Name of the provider that produced or re-weighted the finding (``None``: generic).
    provider: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity.label,
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "location": self.location,
            "provider": self.provider,
        }


@dataclass(frozen=True)
class Recommendation:
    """An action to take, derived from a finding."""

    code: str
    severity: Severity
    text: str

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "severity": self.severity.label, "text": self.text}


def build_recommendations(findings: list[Finding]) -> list[Recommendation]:
    """The recommendations of the findings, most severe first, without duplicates."""
    seen: set[str] = set()
    result: list[Recommendation] = []
    for finding in sorted(findings, key=lambda f: -f.severity):
        if not finding.recommendation or finding.recommendation in seen:
            continue
        seen.add(finding.recommendation)
        result.append(Recommendation(finding.code, finding.severity, finding.recommendation))
    return result


@dataclass
class ScoreCard:
    """The score of a message for one audience: any server (generic) or one provider."""

    name: str
    title: str
    findings: list[Finding] = field(default_factory=list)
    #: Static advice of the provider (its published sender guidelines).
    guidelines: list[str] = field(default_factory=list)
    docs_url: str = ""

    @property
    def score(self) -> int:
        return compute_score(self.findings)

    @property
    def grade(self) -> str:
        return grade_for(self.score)[0]

    @property
    def verdict(self) -> str:
        return grade_for(self.score)[1]

    @property
    def counts(self) -> dict[str, int]:
        return {s.label: n for s, n in sorted(count_by_severity(self.findings).items())}

    @property
    def recommendations(self) -> list[Recommendation]:
        return build_recommendations(self.findings)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity, f.category, f.code))

    def to_dict(self, *, min_severity: Severity = Severity.INFO) -> dict[str, Any]:
        findings = [f for f in self.sorted_findings() if f.severity >= min_severity]
        return {
            "name": self.name,
            "title": self.title,
            "score": self.score,
            "grade": self.grade,
            "verdict": self.verdict,
            "counts": self.counts,
            "findings": [f.to_dict() for f in findings],
            "recommendations": [
                r.to_dict() for r in self.recommendations if r.severity >= min_severity
            ],
            "guidelines": list(self.guidelines),
            "docs_url": self.docs_url,
        }


@dataclass(frozen=True)
class CheckResult:
    """The outcome of one check, for the full list of checks of a report.

    ``status`` is ``"success"`` (no finding, or only ``info`` ones), ``"fail"`` (at least one
    ``minor`` or worse finding), ``"error"`` (the check crashed) or ``"skipped"`` (disabled by
    the settings or by the section). The findings are the ones left after the settings applied.
    """

    id: str
    category: str
    section: str
    description: str
    status: str
    #: Highest severity among the findings of the check (``None`` without any).
    severity: Severity | None = None
    codes: tuple[str, ...] = ()
    error: str = ""

    @property
    def passed(self) -> bool:
        return self.status == "success"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "section": self.section,
            "description": self.description,
            "status": self.status,
            "passed": self.passed,
            "severity": self.severity.label if self.severity is not None else None,
            "codes": list(self.codes),
            "error": self.error,
        }


@dataclass
class QualityReport:
    """The result of :func:`poubelmail.quality.analyze`."""

    #: Provider-independent score card (the generic checks only).
    overall: ScoreCard
    #: One score card per provider, by provider name.
    providers: dict[str, ScoreCard] = field(default_factory=dict)
    mail_type: str = "transactional"
    mail_type_requested: str = "auto"
    dns_enabled: bool = False
    #: Providers whose domains match a recipient of the message.
    recipient_providers: list[str] = field(default_factory=list)
    checks_run: int = 0
    #: ``code -> error`` of the checks that crashed (the report is still produced).
    checks_failed: dict[str, str] = field(default_factory=dict)
    checks_disabled: list[str] = field(default_factory=list)
    #: The outcome of every registered check, in registration order (skipped ones included).
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def score(self) -> int:
        return self.overall.score

    @property
    def grade(self) -> str:
        return self.overall.grade

    @property
    def findings(self) -> list[Finding]:
        return self.overall.findings

    @property
    def lowest_score(self) -> int:
        """The worst score over the generic card and every provider card."""
        return min([self.overall.score, *(card.score for card in self.providers.values())])

    def summary(self) -> dict[str, Any]:
        """A compact form (scores only), used in the lists of messages."""
        return {
            "score": self.score,
            "grade": self.grade,
            "counts": self.overall.counts,
            "providers": {
                name: {"score": card.score, "grade": card.grade}
                for name, card in self.providers.items()
            },
            "lowest_score": self.lowest_score,
        }

    def to_dict(self, *, min_severity: Severity = Severity.INFO) -> dict[str, Any]:
        data = self.overall.to_dict(min_severity=min_severity)
        data.pop("name")
        data.pop("title")
        data.pop("guidelines")
        data.pop("docs_url")
        data.update(
            {
                "mail_type": self.mail_type,
                "mail_type_requested": self.mail_type_requested,
                "dns": self.dns_enabled,
                "lowest_score": self.lowest_score,
                "recipient_providers": self.recipient_providers,
                "providers": {
                    name: card.to_dict(min_severity=min_severity)
                    for name, card in self.providers.items()
                },
                "checks_run": self.checks_run,
                "checks_failed": self.checks_failed,
                "checks_disabled": self.checks_disabled,
                "checks": [c.to_dict() for c in self.checks],
                "checks_summary": {
                    status: sum(1 for c in self.checks if c.status == status)
                    for status in ("success", "fail", "error", "skipped")
                },
            }
        )
        return data
