"""Typed view of the deliverability reports returned by the poubelmail quality API."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("info", "minor", "major", "critical")


@dataclass
class QualityFinding:
    """A problem found in a message."""

    code: str
    severity: str
    category: str
    title: str
    detail: str = ""
    recommendation: str = ""
    location: str = ""
    provider: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> QualityFinding:
        return cls(
            **{k: data.get(k, "" if k != "provider" else None) for k in cls.__dataclass_fields__}
        )

    def __str__(self) -> str:
        return f"[{self.severity}] {self.code}: {self.title}"


@dataclass
class QualityRecommendation:
    code: str
    severity: str
    text: str


@dataclass
class QualityCard:
    """A score for one audience: any server (``name == "generic"``) or one provider."""

    name: str
    score: int
    grade: str
    verdict: str
    counts: dict[str, int] = field(default_factory=dict)
    findings: list[QualityFinding] = field(default_factory=list)
    recommendations: list[QualityRecommendation] = field(default_factory=list)
    title: str = ""
    guidelines: list[str] = field(default_factory=list)
    docs_url: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any], name: str = "generic") -> QualityCard:
        return cls(
            name=data.get("name", name),
            score=data["score"],
            grade=data["grade"],
            verdict=data["verdict"],
            counts=dict(data.get("counts", {})),
            findings=[QualityFinding.from_dict(f) for f in data.get("findings", [])],
            recommendations=[QualityRecommendation(**r) for r in data.get("recommendations", [])],
            title=data.get("title", ""),
            guidelines=list(data.get("guidelines", [])),
            docs_url=data.get("docs_url", ""),
        )

    def codes(self) -> set[str]:
        return {f.code for f in self.findings}

    def has(self, code: str) -> bool:
        """True when a finding with this code was reported."""
        return code in self.codes()

    def at_least(self, severity: str) -> list[QualityFinding]:
        """The findings of this severity or worse."""
        floor = SEVERITIES.index(severity)
        return [f for f in self.findings if SEVERITIES.index(f.severity) >= floor]


@dataclass
class QualityReport(QualityCard):
    """The deliverability report of a message: the generic card plus one card per provider."""

    mail_type: str = "transactional"
    dns: bool = False
    lowest_score: int = 0
    recipient_providers: list[str] = field(default_factory=list)
    providers: dict[str, QualityCard] = field(default_factory=dict)
    checks_run: int = 0
    checks_failed: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any], name: str = "generic") -> QualityReport:
        card = QualityCard.from_dict(data, name)
        return cls(
            **{f: getattr(card, f) for f in QualityCard.__dataclass_fields__},
            mail_type=data.get("mail_type", "transactional"),
            dns=bool(data.get("dns", False)),
            lowest_score=data.get("lowest_score", card.score),
            recipient_providers=list(data.get("recipient_providers", [])),
            providers={
                n: QualityCard.from_dict(c, n) for n, c in data.get("providers", {}).items()
            },
            checks_run=data.get("checks_run", 0),
            checks_failed=dict(data.get("checks_failed", {})),
        )

    def assert_score(self, minimum: int, *, provider: str | None = None) -> None:
        """Raise ``AssertionError`` listing the problems when the score is below ``minimum``.

        With ``provider`` the score of that provider is used, otherwise the generic one.
        """
        card = self.providers[provider] if provider else self
        if card.score >= minimum:
            return
        lines = [f"quality score {card.score}/100 ({card.grade}) is below {minimum}"]
        lines += [f"  {finding}" for finding in card.at_least("minor")]
        raise AssertionError("\n".join(lines))
