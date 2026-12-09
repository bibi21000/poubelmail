"""The special ``quality`` mailboxes and the checks each of them runs by default."""

from __future__ import annotations

import re
from typing import Any

from poubelmail.quality.registry import SECTION_EMAIL, SECTION_EXPERIMENTAL, SECTION_EXTERNAL
from poubelmail.quality.settings import QualitySettings

#: ``quality``, ``quality1``, ``quality-gmail``, ``quality.newsletter``... but not ``qualityteam``.
_QUALITY_BOX = re.compile(r"^quality(?![a-z])")
_STRICT_BOX = re.compile(r"^quality-strict(?![a-z])")
_EXPERIMENTAL_BOX = re.compile(r"^quality-exp(?![a-z])")

#: The built-in mailboxes and the sections they run (``quality`` and any other ``quality…``
#: mailbox run the ``email`` section only).
PRESETS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("quality", (SECTION_EMAIL,)),
    ("quality-strict", (SECTION_EMAIL, SECTION_EXTERNAL)),
    ("quality-exp", (SECTION_EMAIL, SECTION_EXTERNAL, SECTION_EXPERIMENTAL)),
)


def is_quality_box(box: str) -> bool:
    """True for the mailboxes whose messages are analysed for deliverability."""
    return bool(_QUALITY_BOX.match(box.lower()))


def default_sections(box: str) -> tuple[str, ...] | None:
    """The sections run by default for ``box`` (``None``: not a quality mailbox, run all)."""
    name = box.lower()
    if _EXPERIMENTAL_BOX.match(name):
        return PRESETS[2][1]
    if _STRICT_BOX.match(name):
        return PRESETS[1][1]
    if _QUALITY_BOX.match(name):
        return PRESETS[0][1]
    return None


def settings_for_box(box: str | None, stored: dict[str, Any] | None = None) -> QualitySettings:
    """The effective settings of a mailbox: its stored settings over the defaults of its name."""
    settings = QualitySettings.from_dict(stored or {})
    if settings.sections is None and box:
        sections = default_sections(box)
        if sections is not None:
            settings.sections = list(sections)
    return settings
