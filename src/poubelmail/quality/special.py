"""The special ``quality`` mailbox."""

from __future__ import annotations

import re

#: ``quality``, ``quality1``, ``quality-gmail``, ``quality.newsletter``... but not ``qualityteam``.
_QUALITY_BOX = re.compile(r"^quality(?![a-z])")


def is_quality_box(box: str) -> bool:
    """True for the mailboxes whose messages are analysed for deliverability."""
    return bool(_QUALITY_BOX.match(box.lower()))
