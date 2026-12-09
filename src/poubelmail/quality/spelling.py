"""Language detection and spell checking for the ``content.spelling`` check.

The languages that are spell-checked are a *deployment* choice: ``--spell-languages`` /
``POUBELMAIL_SPELL_LANGUAGES`` (default ``fr,en,de``); the Docker image only ships the
dictionaries of its ``SPELL_LANGUAGES`` build argument. The spell checker is
`pyspellchecker <https://pypi.org/project/pyspellchecker/>`_ (``pip install
poubelmail[spelling]``), a pure Python library: nothing else to install on the system.

The language is detected from the message itself (stop words and letters typical of each
language), the ``Content-Language`` header and ``<html lang>`` being used as a hint.
"""

from __future__ import annotations

import os
import re
import threading
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

DEFAULT_LANGUAGES: tuple[str, ...] = ("fr", "en", "de")
ENV_LANGUAGES = "POUBELMAIL_SPELL_LANGUAGES"

#: A word: letters (any alphabet), with ' or - inside (``l'email``, ``peut-être``).
APOSTROPHE = chr(0x2019)  # the typographic apostrophe
WORD = re.compile(rf"[^\W\d_]+(?:['{APOSTROPHE}-][^\W\d_]+)*")
_URL = re.compile(r"(?:https?://|www\.)\S+|\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.I)
_SENTENCE_END = ".!?:" + chr(0x2026) + chr(0xBF) + chr(0xA1)
_ELISIONS = ("jusqu", "lorsqu", "puisqu", "quoiqu", "qu", "l", "d", "j", "n", "s", "c", "m", "t")
_MAX_CHARS = 30_000


def _w(text: str) -> frozenset[str]:
    return frozenset(text.split())


#: Frequent words of each language that tell it apart; the detection counts them.
STOPWORDS: dict[str, frozenset[str]] = {
    "en": _w(
        "the and you your for with this that are was have has not but from they will would can "
        "our all any been were their there what when which about more please thanks thank "
        "order shipped hello dear regards team click here now"
    ),
    "fr": _w(
        "le la les des une est pas que qui dans pour sur avec vous votre vos nous notre sont "
        "ont mais ou donc car très cette ces aux par plus bonjour merci cordialement commande "
        "avez être fait comme tout tous aussi sans sous chez ici"
    ),
    "de": _w(
        "der die das und ist nicht ein eine einen mit für auf dem den von zu sie ihre ihr wir "
        "ich sind haben wird werden bei auch nach wie oder aber noch nur über vielen dank "
        "hallo bitte freundlichen grüßen bestellung"
    ),
    "es": _w(
        "el la los las una que por con para como pero sus muy gracias hola pedido está estamos "
        "usted nuestro del más también sobre entre cuando"
    ),
    "it": _w(
        "il lo gli che per con una non sono come anche più suo grazie ciao ordine della delle "
        "degli nostro questo questa quando"
    ),
    "nl": _w(
        "het een van dat niet zijn voor met ook maar bij naar uw wij ons dank bedankt "
        "bestelling hallo deze wordt worden"
    ),
    "pt": _w(
        "os as uma que para com não mais são como mas seu sua obrigado olá pedido nosso também "
        "sobre quando você"
    ),
}
#: Letters that are (almost) only found in one language.
_LETTERS = {"de": "ßäöü", "es": "ñ¿¡", "fr": "çœ", "pt": "ãõ"}


@dataclass
class Detection:
    """The outcome of the language detection of a text."""

    language: str | None
    confident: bool
    hits: dict[str, int] = field(default_factory=dict)


def words_of(text: str) -> list[str]:
    return WORD.findall(_URL.sub(" ", text))


def detect_language(text: str, *, min_words: int = 8) -> Detection:
    """Guess the language of ``text`` from its stop words; ``confident`` when it is clear-cut."""
    words = [w.lower().replace(APOSTROPHE, "'") for w in words_of(text)]
    if len(words) < min_words:
        return Detection(None, False)
    hits = Counter()
    for word in words:
        for language, stop in STOPWORDS.items():
            if word in stop:
                hits[language] += 1
    lowered = text.lower()
    for language, letters in _LETTERS.items():
        hits[language] += sum(lowered.count(c) for c in letters)
    ranked = [(lang, n) for lang, n in hits.most_common(2) if n > 0]
    if not ranked:
        return Detection(None, False, dict(hits))
    ranked = ranked[:2]
    best, best_hits = ranked[0]
    second_hits = ranked[1][1] if len(ranked) > 1 else 0
    confident = best_hits >= 3 and best_hits >= 1.5 * second_hits
    return Detection(best, confident, dict(hits))


def normalise_language(tag: str | None) -> str | None:
    """``fr-FR`` / ``FR_ca`` / ``de`` -> ``fr`` / ``fr`` / ``de``."""
    if not tag:
        return None
    first = re.split(r"[-_,;\s]", tag.strip().lower(), maxsplit=1)[0]
    return first if re.fullmatch(r"[a-z]{2,3}", first) else None


# ---------------------------------------------------------------------------- dictionaries

_lock = threading.Lock()
_configured: tuple[str, ...] | None = None
_checkers: dict[str, object] = {}


def available() -> bool:
    """True when pyspellchecker is installed."""
    try:
        import spellchecker  # noqa: F401
    except ImportError:
        return False
    return True


def resources_dir() -> str | None:
    """The folder of the pyspellchecker dictionaries (``None``: not installed)."""
    try:
        import spellchecker
    except ImportError:
        return None
    return os.path.join(os.path.dirname(spellchecker.__file__), "resources")


def installed_languages() -> list[str]:
    """The languages whose dictionary is installed (the image may ship only a few)."""
    folder = resources_dir()
    if folder is None:
        return []
    return sorted(f[: -len(".json.gz")] for f in os.listdir(folder) if f.endswith(".json.gz"))


def prune_dictionaries(keep: str | Iterable[str]) -> list[str]:
    """Delete the dictionaries that are not in ``keep``; returns the deleted languages.

    Used by the Docker build (``SPELL_LANGUAGES``) to ship only the wanted languages.

    :raises ValueError: a wanted language has no dictionary (nothing is deleted).
    """
    wanted = parse_languages(keep)
    folder = resources_dir()
    if folder is None:
        raise ValueError("pyspellchecker is not installed")
    installed = installed_languages()
    missing = [lang for lang in wanted if lang not in installed]
    if missing:
        raise ValueError(
            f"no spelling dictionary for: {', '.join(missing)} (available: {', '.join(installed)})"
        )
    removed = [lang for lang in installed if lang not in wanted]
    for lang in removed:
        os.remove(os.path.join(folder, f"{lang}.json.gz"))
    return removed


def parse_languages(value: str | Iterable[str]) -> tuple[str, ...]:
    """``"fr, en de"`` -> ``("fr", "en", "de")``."""
    items = re.split(r"[\s,;]+", value) if isinstance(value, str) else list(value)
    return tuple(dict.fromkeys(i.strip().lower() for i in items if i.strip()))


def configure(languages: str | Iterable[str] | None) -> tuple[str, ...]:
    """Choose the spell-checked languages (``None``: the environment, then the default).

    :raises ValueError: a language has no installed dictionary (when pyspellchecker is present).
    """
    global _configured
    chosen = parse_languages(languages) if languages is not None else ()
    if not chosen:
        chosen = parse_languages(os.environ.get(ENV_LANGUAGES, "")) or DEFAULT_LANGUAGES
    if available():
        installed = installed_languages()
        missing = [lang for lang in chosen if lang not in installed]
        if missing:
            raise ValueError(
                f"no spelling dictionary for: {', '.join(missing)} "
                f"(installed: {', '.join(installed) or 'none'})"
            )
    with _lock:
        _configured = chosen
        _checkers.clear()
    return chosen


def languages() -> tuple[str, ...]:
    """The spell-checked languages."""
    if _configured is not None:
        return _configured
    return parse_languages(os.environ.get(ENV_LANGUAGES, "")) or DEFAULT_LANGUAGES


def checker(language: str):
    """The (cached) dictionary of ``language``."""
    with _lock:
        if language not in _checkers:
            from spellchecker import SpellChecker

            # distance 1: the suggestions stay fast, even for the German dictionary
            _checkers[language] = SpellChecker(language=language, distance=1)
        return _checkers[language]


# ---------------------------------------------------------------------------- spell checking


@dataclass
class Misspelling:
    word: str
    language: str
    count: int = 1
    suggestion: str | None = None


def _known(language: str, word: str) -> bool:
    return word in checker(language).word_frequency.dictionary  # type: ignore[attr-defined]


def _is_compound(language: str, word: str, depth: int = 3) -> bool:
    """German/Dutch compounds: the word is made of known words (``Paket|verfolgung``)."""
    if _known(language, word):
        return True
    if depth == 1 or len(word) < 6:
        return False
    for cut in range(3, len(word) - 2):
        head, tail = word[:cut], word[cut:]
        if not _known(language, head):
            continue
        for link in ("", "s", "n", "en", "e", "es"):
            rest = tail[len(link) :]
            if tail.startswith(link) and len(rest) >= 3 and _is_compound(language, rest, depth - 1):
                return True
    return False


def is_correct(language: str, word: str, fallbacks: tuple[str, ...] = ()) -> bool:
    """Is ``word`` (any case, ``'`` and ``-`` allowed) a word of ``language``?"""
    word = word.lower().replace(APOSTROPHE, "'")
    languages_to_try = (language, *[f for f in fallbacks if f != language])

    def ok(candidate: str) -> bool:
        for lang in languages_to_try:
            if _known(lang, candidate):
                return True
        return language in ("de", "nl") and _is_compound(language, candidate)

    if ok(word):
        return True
    if "'" in word:
        head, _, tail = word.partition("'")
        if head in _ELISIONS and (len(tail) < 3 or is_correct(language, tail, fallbacks)):
            return True
        return all(len(p) < 3 or is_correct(language, p, fallbacks) for p in word.split("'"))
    if "-" in word:
        return all(len(p) < 2 or is_correct(language, p, fallbacks) for p in word.split("-"))
    return False


def candidate_words(text: str, ignore: frozenset[str] = frozenset()) -> Iterable[str]:
    """The words of ``text`` worth checking: no acronyms, names, URLs, codes or ignored words."""
    text = _URL.sub(" ", text[:_MAX_CHARS])
    previous = ""  # last non-space character before the word
    position = 0
    for match in WORD.finditer(text):
        word = match.group(0)
        gap = text[position : match.start()].strip()
        if gap:
            previous = gap[-1]
        position = match.end()
        start, end = match.start(), match.end()
        if (start and text[start - 1].isdigit()) or (end < len(text) and text[end].isdigit()):
            continue  # part of a code such as A12b or 3rd
        if len(word) < 4 or word.isupper() or word.lower() in ignore:
            continue
        if any(c.isupper() for c in word[1:]):
            continue  # camelCase, iPhone, McDonald's
        sentence_start = previous in ("", *_SENTENCE_END) or "\n" in text[max(0, start - 3) : start]
        if word[0].isupper() and not sentence_start:
            continue  # a proper noun in the middle of a sentence
        yield word


def check_text(
    text: str,
    language: str,
    *,
    ignore: frozenset[str] = frozenset(),
    fallbacks: tuple[str, ...] = ("en",),
) -> tuple[int, dict[str, Misspelling]]:
    """Spell-check ``text`` in ``language``: ``(words checked, {word: Misspelling})``."""
    checked = 0
    wrong: dict[str, Misspelling] = {}
    usable = tuple(f for f in fallbacks if f in languages())
    for word in candidate_words(text, ignore):
        checked += 1
        if is_correct(language, word, usable):
            continue
        key = word.lower()
        if key in wrong:
            wrong[key].count += 1
        else:
            wrong[key] = Misspelling(word, language)
    return checked, wrong


def suggest(language: str, word: str) -> str | None:
    """The most likely correction of a misspelled word (``None``: no idea)."""
    suggestion = checker(language).correction(word.lower())
    return suggestion if suggestion and suggestion != word.lower() else None


def main(argv: list[str] | None = None) -> int:
    """``python -m poubelmail.quality.spelling LANGUAGES``: keep only these dictionaries."""
    import sys

    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m poubelmail.quality.spelling LANGUAGES  (e.g. fr,en,de)")
        return 2
    try:
        removed = prune_dictionaries(args[0])
    except ValueError as exc:
        print(f"error: {exc}")
        return 1
    print(
        f"spelling dictionaries kept: {', '.join(parse_languages(args[0]))}; removed: "
        f"{', '.join(removed) or 'none'}"
    )
    return 0


if __name__ == "__main__":  # pragma: no cover - tested by running the file as __main__
    raise SystemExit(main())
