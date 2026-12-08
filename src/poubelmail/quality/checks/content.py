"""Checks of the wording of the message."""

from __future__ import annotations

import re
from collections.abc import Iterator

from poubelmail.quality.checks._common import spam_phrases_in
from poubelmail.quality.context import MailContext
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "content"


@check("content.wording", category=CAT, description="Spam wording, capitals and exclamation marks")
def wording(ctx: MailContext) -> Iterator[F]:
    """Spam wording, capital letters and exclamation marks in the body."""
    text = ctx.visible_text
    if not text:
        return
    phrases = spam_phrases_in(text)
    if phrases:
        yield F(
            "content.spam_phrases", S.MAJOR if len(phrases) >= 3 else S.MINOR,
            f"The body uses {len(phrases)} expression(s) that spam filters watch",
            detail=", ".join(repr(p) for p in phrases[:8]),
            recommendation="Reword the content without the typical marketing-spam expressions.",
        )  # fmt: skip
    letters = [c for c in text if c.isalpha()]
    if len(letters) >= 40 and sum(c.isupper() for c in letters) / len(letters) > 0.5:
        yield F(
            "content.all_caps", S.MINOR, "More than half of the letters are capitals",
            recommendation="Write in normal case.",
        )  # fmt: skip
    if text.count("!") >= 5 or re.search(r"!{3,}", text):
        yield F(
            "content.exclamations", S.MINOR, "The body has many exclamation marks",
            recommendation="Use at most an exclamation mark or two.",
        )  # fmt: skip
    if re.search(r"[$€£]\s?\d[\d.,]*\s?(?:k|m)?\b.*[$€£]\s?\d", text) and len(text) < 300:
        yield F(
            "content.money", S.MINOR, "The short body is full of amounts of money",
            recommendation="Avoid money-centred wording in short messages.",
        )  # fmt: skip
