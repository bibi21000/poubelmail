"""Per-user quality settings: which checks run, which findings are kept, and how severe they are.

The settings of a user (a mailbox, usually ``quality`` or ``quality-something``) are stored as a
JSON object, edited with ``PUT /api/users/<name>/quality`` and applied to every analysis of the
mail it received. They are validated against the registered checks and providers, so a typo is a
400 error and not a silently ignored option.
"""

from __future__ import annotations

import dataclasses
import fnmatch
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from poubelmail.quality.context import MAIL_TYPES
from poubelmail.quality.model import Finding, Severity
from poubelmail.quality.registry import SECTIONS, Registry

SETTING_KEYS = (
    "sections",
    "disabled_checks",
    "ignored_codes",
    "severity_overrides",
    "mail_type",
    "providers",
    "min_severity",
    "dns",
)


@dataclass
class QualitySettings:
    """The quality options of one user; the defaults change nothing."""

    #: sections of checks that run (``email``, ``external``, ``experimental``); ``None``: the
    #: default of the mailbox (see :func:`poubelmail.quality.special.settings_for_box`).
    sections: list[str] | None = None
    #: ids of the checks that must not run (``"content.links"``; ``fnmatch`` patterns allowed).
    disabled_checks: list[str] = field(default_factory=list)
    #: finding codes (or ``fnmatch`` patterns) dropped from the reports.
    ignored_codes: list[str] = field(default_factory=list)
    #: finding code (or pattern) -> forced severity.
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    #: default mail type (``auto``, ``transactional``, ``bulk``); ``None``: ``auto``.
    mail_type: str | None = None
    #: default providers to score for; empty: all of them.
    providers: list[str] = field(default_factory=list)
    #: default minimal severity of the listed findings; ``None``: everything.
    min_severity: Severity | None = None
    #: force the DNS checks on or off; ``None``: follow the server configuration.
    dns: bool | None = None

    # ------------------------------------------------------------------ (de)serialisation

    @classmethod
    def from_dict(
        cls, data: Mapping[str, Any], registry: Registry | None = None
    ) -> QualitySettings:
        """Parse and validate a settings object. :raises ValueError: on any invalid value."""
        if not isinstance(data, Mapping):
            raise ValueError("quality settings must be a JSON object")
        unknown = sorted(set(data) - set(SETTING_KEYS))
        if unknown:
            raise ValueError(
                f"unknown quality setting(s): {', '.join(unknown)} "
                f"(available: {', '.join(SETTING_KEYS)})"
            )
        settings = cls()
        if data.get("sections") is not None:
            settings.sections = [s.lower() for s in _string_list(data, "sections")]
            bad = [s for s in settings.sections if s not in SECTIONS]
            if bad:
                raise ValueError(
                    f"unknown section(s): {', '.join(bad)} (available: {', '.join(SECTIONS)})"
                )
        settings.disabled_checks = _string_list(data, "disabled_checks")
        settings.ignored_codes = _string_list(data, "ignored_codes")
        settings.providers = [p.lower() for p in _string_list(data, "providers")]
        raw_overrides = data.get("severity_overrides") or {}
        if not isinstance(raw_overrides, Mapping):
            raise ValueError("'severity_overrides' must be an object {code: severity}")
        settings.severity_overrides = {
            str(code): Severity.parse(sev) for code, sev in raw_overrides.items()
        }
        mail_type = data.get("mail_type")
        if mail_type is not None:
            if not isinstance(mail_type, str) or mail_type.lower() not in MAIL_TYPES:
                raise ValueError(f"'mail_type' must be one of: {', '.join(MAIL_TYPES)}")
            settings.mail_type = mail_type.lower()
        if data.get("min_severity") is not None:
            settings.min_severity = Severity.parse(data["min_severity"])
        dns = data.get("dns")
        if dns is not None and not isinstance(dns, bool):
            raise ValueError("'dns' must be true, false or null")
        settings.dns = dns
        if registry is not None:
            settings.validate(registry)
        return settings

    def validate(self, registry: Registry) -> None:
        """Check the check ids and the provider names against ``registry``."""
        for pattern in self.disabled_checks:
            if not any(fnmatch.fnmatchcase(cid, pattern) for cid in registry.checks):
                raise ValueError(
                    f"unknown check {pattern!r} "
                    f"(available: {', '.join(sorted(registry.checks)) or 'none'})"
                )
        missing = [p for p in self.providers if p not in registry.providers]
        if missing:
            raise ValueError(
                f"unknown provider(s): {', '.join(missing)} "
                f"(available: {', '.join(sorted(registry.providers)) or 'none'})"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "sections": None if self.sections is None else list(self.sections),
            "disabled_checks": list(self.disabled_checks),
            "ignored_codes": list(self.ignored_codes),
            "severity_overrides": {c: s.label for c, s in self.severity_overrides.items()},
            "mail_type": self.mail_type,
            "providers": list(self.providers),
            "min_severity": self.min_severity.label if self.min_severity is not None else None,
            "dns": self.dns,
        }

    # ------------------------------------------------------------------ application

    def check_enabled(self, check_id: str, section: str | None = None) -> bool:
        if section is not None and self.sections is not None and section not in self.sections:
            return False
        return not any(fnmatch.fnmatchcase(check_id, p) for p in self.disabled_checks)

    def apply(self, findings: list[Finding]) -> list[Finding]:
        """Drop the ignored findings and force the overridden severities."""
        result: list[Finding] = []
        for finding in findings:
            if any(fnmatch.fnmatchcase(finding.code, p) for p in self.ignored_codes):
                continue
            severity = self._override(finding.code)
            if severity is not None and severity != finding.severity:
                finding = dataclasses.replace(finding, severity=severity)
            result.append(finding)
        return result

    def _override(self, code: str) -> Severity | None:
        if code in self.severity_overrides:
            return self.severity_overrides[code]
        matching = [p for p in self.severity_overrides if fnmatch.fnmatchcase(code, p)]
        return self.severity_overrides[max(matching, key=len)] if matching else None


def _string_list(data: Mapping[str, Any], key: str) -> list[str]:
    value = data.get(key) or []
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{key!r} must be a list of strings")
    return list(dict.fromkeys(v.strip() for v in value if v.strip()))
