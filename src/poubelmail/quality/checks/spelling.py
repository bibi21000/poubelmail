"""Spell check and language of the message.

The language is detected from the message (``Content-Language`` and ``<html lang>`` are only
hints); only the languages of ``--spell-languages`` (default ``fr,en,de``) are checked.
Spelling mistakes are a classic sign of phishing and spam, and of an unprofessional sender.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from poubelmail.quality import spelling
from poubelmail.quality.context import MailContext
from poubelmail.quality.html_doc import url_host
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "content"
_HTML_LANG = re.compile(r"<html\b[^>]*?\blang\s*=\s*[\"']?([A-Za-z_-]+)", re.I)
_MIN_PARAGRAPH_WORDS = 8
#: Unique mistakes from which (or 3 mistakes making up this share of the words) it is major.
MAJOR_UNIQUE = 5
MAJOR_RATIO = 0.04
MAX_LISTED = 8


def declared_language(ctx: MailContext) -> str | None:
    """The language the sender declares (``Content-Language``, else ``<html lang>``)."""
    declared = spelling.normalise_language(ctx.header("Content-Language"))
    if declared:
        return declared
    match = _HTML_LANG.search(ctx.html or "")
    return spelling.normalise_language(match.group(1)) if match else None


def message_language(ctx: MailContext) -> spelling.Detection:
    """The language of the message: detected, the declared one being the fallback."""
    detection = spelling.detect_language(ctx.visible_text)
    if detection.confident:
        return detection
    declared = declared_language(ctx)
    if declared:
        return spelling.Detection(declared, False, detection.hits)
    return detection


def _ignored_words(ctx: MailContext) -> frozenset[str]:
    """Brand and sender names are not mistakes: sender name, domains, link hosts."""
    words: set[str] = set()
    for address in ctx.from_addresses:
        words.update(w.lower() for w in spelling.words_of(address.display_name or ""))
        words.update(re.split(r"[^a-z0-9]+", (address.domain or "").lower()))
    for link in ctx.html_doc.links:
        words.update(re.split(r"[^a-z0-9]+", url_host(link.href).lower()))
    return frozenset(w for w in words if w)


@check(
    "content.language",
    category=CAT,
    description="Detects the language of the message and compares it with the declared one",
)
def language(ctx: MailContext) -> Iterator[F]:
    declared = declared_language(ctx)
    detection = spelling.detect_language(ctx.visible_text)
    known = detection.language in spelling.STOPWORDS and declared in spelling.STOPWORDS
    if declared and detection.confident and detection.language != declared and known:
        yield F(
            "content.language.mismatch", S.MINOR,
            f"The message is declared as {declared} but looks written in {detection.language}",
            recommendation="Fix the Content-Language header or the lang attribute of <html>, "
            "or the language of the text.",
            location="Content-Language",
        )  # fmt: skip


@check(
    "content.spelling",
    category=CAT,
    description="Spell check of the subject and the text, in the language of the message "
    "(needs pyspellchecker)",
)
def spell_check(ctx: MailContext) -> Iterator[F]:
    if not spelling.available():
        yield F(
            "content.spelling.unavailable", S.INFO, "The spell check did not run",
            detail="pyspellchecker is not installed.",
            recommendation="pip install 'poubelmail[spelling]'",
        )  # fmt: skip
        return
    supported = spelling.languages()
    text = ctx.visible_text
    body_words = len(spelling.words_of(text))
    detection = message_language(ctx)
    if detection.language is None and body_words >= _MIN_PARAGRAPH_WORDS:
        yield F(
            "content.spelling.language_unknown", S.INFO, "The language of the message is unknown",
            detail="The text is not recognisable enough to be spell-checked.",
        )  # fmt: skip
    ignore = _ignored_words(ctx)
    wrong: dict[tuple[str, str], spelling.Misspelling] = {}
    unsupported: set[str] = set()
    checked = 0
    paragraphs = [p for p in re.split(r"\n\s*\n", ctx.text.strip() or text) if p.strip()]
    for paragraph in paragraphs:
        own = spelling.detect_language(paragraph, min_words=_MIN_PARAGRAPH_WORDS)
        lang = own.language if own.confident else detection.language
        if lang is None:
            continue
        if lang not in supported:
            unsupported.add(lang)
            continue
        # A short paragraph ("Cordialement,") may be in any language of the message.
        sure = own.confident or len(spelling.words_of(paragraph)) >= _MIN_PARAGRAPH_WORDS
        count, mistakes = spelling.check_text(
            paragraph, lang, ignore=ignore, fallbacks=("en",) if sure else supported
        )
        checked += count
        for key, mistake in mistakes.items():
            known = wrong.get((lang, key))
            if known:
                known.count += mistake.count
            else:
                wrong[(lang, key)] = mistake
    if unsupported:
        yield F(
            "content.spelling.language_unsupported", S.INFO,
            f"Not spell-checked: {', '.join(sorted(unsupported))}",
            detail=f"Spell-checked languages: {', '.join(supported)}.",
            recommendation="Add the language to --spell-languages (and to the SPELL_LANGUAGES "
            "build argument of the Docker image).",
        )  # fmt: skip
    subject = ctx.header("Subject") or ""
    subject_lang = detection.language if detection.language in supported else None
    if subject_lang and subject.strip():
        _, subject_wrong = spelling.check_text(subject, subject_lang, ignore=ignore)
        if subject_wrong:
            listed = _describe(list(subject_wrong.values()))
            yield F(
                "content.spelling.subject", S.MAJOR,
                "Possible spelling mistake in the subject",
                detail=listed, location="Subject",
                recommendation="A typo in the subject is the first thing a recipient (and a "
                "filter) sees: proofread it.",
            )  # fmt: skip
    if not wrong:
        return
    mistakes = sorted(wrong.values(), key=lambda m: (-m.count, m.word))
    ratio = sum(m.count for m in mistakes) / max(checked, 1)
    many = len(mistakes) >= MAJOR_UNIQUE or (len(mistakes) >= 3 and ratio >= MAJOR_RATIO)
    severity = S.MAJOR if many else S.MINOR
    languages = ", ".join(sorted({m.language for m in mistakes}))
    yield F(
        "content.spelling.errors", severity,
        f"{len(mistakes)} possible spelling mistake{'s' if len(mistakes) > 1 else ''} "
        f"({languages})",
        detail=_describe(mistakes) + f" ({ratio:.1%} of {checked} words checked)",
        recommendation="Proofread the text: spelling mistakes are a classic sign of phishing and "
        "spam. Brand names the dictionary does not know can be ignored.",
        location="body",
    )  # fmt: skip


def _describe(mistakes: list[spelling.Misspelling]) -> str:
    parts = []
    for mistake in mistakes[:MAX_LISTED]:
        suggestion = spelling.suggest(mistake.language, mistake.word)
        parts.append(f"{mistake.word} -> {suggestion}" if suggestion else mistake.word)
    more = len(mistakes) - MAX_LISTED
    return "; ".join(parts) + (f"; and {more} more" if more > 0 else "")
