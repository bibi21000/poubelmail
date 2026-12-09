"""EXPERIMENTAL: detection of fake mail (spoofed senders, look-alike domains, phishing).

Imagine you had to build your own detector of fake e-mail, with nothing but the message: this
module is that detector. It looks for the signs that a message pretends to be somebody else:

* ``fake.identity``: the display name or the Reply-To lies about who sends the message;
* ``fake.lookalike``: the sender or link domains imitate a well-known brand (typosquatting,
  homoglyphs, punycode, brand inside a sub-domain);
* ``fake.links``: link texts that name a brand but go elsewhere, login links on throw-away TLDs;
* ``fake.language``: the vocabulary of credential phishing, threats, scams (English and French);
* ``fake.forgery``: sender addresses that have nothing to do with one another;
* ``fake.attachments``: the attachments typical of phishing kits.

Every sign has a *weight*; ``fake.verdict`` adds the weights up into a 0-100 "fakeness" and says
how likely it is that the message is fake. Heuristics are never proof: this section is
``experimental`` and only runs for the mailboxes (``quality-exp``) that ask for it.
"""

from __future__ import annotations

import re
import unicodedata
import weakref
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from poubelmail.quality.checks._common import FREEMAIL_DOMAINS, is_ip
from poubelmail.quality.checks.html import _registered, all_urls
from poubelmail.quality.context import MailContext, parse_addresses
from poubelmail.quality.html_doc import url_host
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import SECTION_EXPERIMENTAL, check

CAT = "authenticity"

#: Well-known brands imitated by phishing, with the domains they really send from.
BRANDS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com", "paypal.fr", "paypal.de", "paypal.co.uk", "paypal.it"}),
    "apple": frozenset({"apple.com", "icloud.com", "me.com", "itunes.com"}),
    "amazon": frozenset(
        {
            "amazon.com",
            "amazon.fr",
            "amazon.de",
            "amazon.co.uk",
            "amazon.it",
            "amazon.es",
            "amazon.ca",
            "amazonaws.com",
            "amazonses.com",
            "amazon.jobs",
        }
    ),
    "google": frozenset({"google.com", "gmail.com", "youtube.com", "googlemail.com", "google.fr"}),
    "microsoft": frozenset(
        {
            "microsoft.com",
            "outlook.com",
            "live.com",
            "office.com",
            "office365.com",
            "hotmail.com",
            "microsoftonline.com",
            "azure.com",
        }
    ),
    "netflix": frozenset({"netflix.com"}),
    "facebook": frozenset({"facebook.com", "facebookmail.com", "meta.com", "fb.com"}),
    "instagram": frozenset({"instagram.com"}),
    "linkedin": frozenset({"linkedin.com"}),
    "dhl": frozenset({"dhl.com", "dhl.de", "dhl.fr"}),
    "fedex": frozenset({"fedex.com"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "dropbox": frozenset({"dropbox.com", "dropboxmail.com"}),
    "github": frozenset({"github.com", "githubusercontent.com"}),
    "laposte": frozenset({"laposte.fr", "laposte.net", "colissimo.fr"}),
    "ameli": frozenset({"ameli.fr", "assurance-maladie.fr"}),
    "orange": frozenset({"orange.fr", "orange.com", "wanadoo.fr"}),
    "impots": frozenset({"impots.gouv.fr", "dgfip.finances.gouv.fr", "gouv.fr"}),
    "bnpparibas": frozenset({"bnpparibas.com", "bnpparibas.net", "bnpparibas.fr"}),
    "creditagricole": frozenset({"credit-agricole.fr", "credit-agricole.com"}),
    "societegenerale": frozenset({"societegenerale.fr", "societegenerale.com"}),
}
#: How a brand is written in a display name or a link text, when it differs from its key.
BRAND_WORDS: dict[str, tuple[str, ...]] = {
    "bnpparibas": ("bnp paribas", "bnpparibas"),
    "creditagricole": ("crédit agricole", "credit agricole"),
    "societegenerale": ("société générale", "societe generale"),
    "impots": ("impots.gouv", "impôts", "dgfip"),
    "ameli": ("ameli", "assurance maladie"),
    "laposte": ("la poste", "laposte", "colissimo"),
}

SUSPICIOUS_TLDS = frozenset(
    [
        "zip",
        "mov",
        "top",
        "xyz",
        "click",
        "work",
        "country",
        "gq",
        "tk",
        "ml",
        "cf",
        "ga",
        "icu",
        "buzz",
        "rest",
        "cyou",
        "monster",
        "sbs",
        "cfd",
        "support",
    ]
)
_LOGIN_PATH = re.compile(
    r"login|log-in|signin|sign-in|verify|verif|secure|account|update|confirm|password|"
    r"connexion|identif|wallet|billing",
    re.I,
)
_ROLE_WORDS = re.compile(
    r"\b(support|security|sécurité|securite|service|billing|admin|helpdesk|help desk|"
    r"customer|client|account|compte|team|équipe|no-?reply)\b",
    re.I,
)
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})
_EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_ARCHIVES = (".zip", ".rar", ".7z", ".iso", ".img", ".gz", ".tar", ".cab")
_ACTIVE_HTML = (".html", ".htm", ".shtml", ".xhtml", ".svg", ".hta")

_CREDENTIALS = re.compile(
    r"verify your (?:account|identity|password|email|information)|"
    r"confirm your (?:account|identity|password|login|details|information)|"
    r"update your (?:payment|billing|account|password|details|information)|"
    r"re-?enter your|enter your (?:password|credentials|card)|sign in to (?:confirm|verify|avoid)|"
    r"v[ée]rifiez votre (?:compte|identit[ée]|mot de passe)|"
    r"confirmez votre (?:compte|identit[ée]|mot de passe)|"
    r"mettez [àa] jour (?:votre|vos) (?:compte|paiement|informations|coordonn[ée]es)|"
    r"saisissez votre (?:mot de passe|num[ée]ro de carte)",
    re.I,
)
_URGENCY = re.compile(
    r"(?:account|compte)\W+(?:\w+\W+){0,3}(?:suspend|suspendu|closed|ferm[ée]|cl[ôo]tur|locked|"
    r"bloqu|limited|limit[ée]|disabled|d[ée]sactiv)|"
    r"within (?:24|48|72) hours|sous (?:24|48|72) ?(?:h|heures)|immediate action|"
    r"action required|action imm[ée]diate|last warning|dernier avertissement|"
    r"unauthori[sz]ed (?:login|access|activity|transaction)|"
    r"activit[ée] (?:suspecte|inhabituelle)|connexion inhabituelle|"
    r"your (?:account|access) (?:will|has) (?:be|been)",
    re.I,
)
_MONEY = re.compile(
    r"gift cards?|cartes? cadeau|wire transfer|virement (?:urgent|imm[ée]diat)|bitcoin|"
    r"crypto(?:currency|monnaie)?|you(?:'ve| have) won|vous avez gagn[ée]|lottery|loterie|"
    r"inheritance|h[ée]ritage|tax refund|remboursement d'imp[ôo]ts|"
    r"claim your (?:prize|reward|refund)|r[ée]clamez (?:votre|vos) (?:prix|gain|remboursement)",
    re.I,
)
_GENERIC_GREETING = re.compile(
    r"^\s*(?:dear (?:customer|user|client|member|account holder)|"
    r"cher (?:client|utilisateur|membre)|ch[èe]re? client\(?e?\)?)\b",
    re.I | re.M,
)
_QR_LURE = re.compile(r"scan (?:the|this|our) (?:qr|code)|scannez (?:le|ce) (?:qr|code)", re.I)
_PASSWORD_MENTION = re.compile(r"password|mot de passe|passcode", re.I)


@dataclass(frozen=True)
class Signal:
    """One sign that the message may be fake, with how much it weighs in the verdict."""

    finding: F
    weight: int


def _signal(code, severity, weight, title, detail="", recommendation="", location=""):
    return Signal(
        F(code, severity, title, detail=detail, recommendation=recommendation, location=location),
        weight,
    )


# ---------------------------------------------------------------------------- helpers


def _levenshtein(a: str, b: str) -> int:
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _official(brand: str, host: str) -> bool:
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in BRANDS[brand])


def _normalise(label: str) -> str:
    label = label.lower().translate(_LEET).replace("rn", "m").replace("vv", "w")
    return label.replace("-", "").replace("_", "")


def impersonated_brand(host: str) -> str | None:
    """The brand that ``host`` imitates without being it (typosquat, brand in the name).

    Every word of the host (labels and hyphen-separated parts, the TLD excepted) is compared
    with the brands, after undoing the usual tricks (``paypa1``, ``rnicrosoft``): an exact
    match, or one typo away for the long brand names.
    """
    host = host.lower().strip(".")
    if not host or is_ip(host) or "." not in host:
        return None
    words = {w for label in host.rpartition(".")[0].split(".") for w in [label, *label.split("-")]}
    for brand in BRANDS:
        if _official(brand, host):
            continue
        for word in words:
            norm = _normalise(word)
            if norm == brand or (len(brand) >= 5 and _levenshtein(norm, brand) == 1):
                return brand
    return None


def _mentioned_brands(text: str) -> list[str]:
    lowered = text.lower()
    found = []
    for brand in BRANDS:
        words = BRAND_WORDS.get(brand, (brand,))
        if any(re.search(rf"(?<![a-z]){re.escape(w)}(?![a-z])", lowered) for w in words):
            found.append(brand)
    return found


def _scripts(text: str) -> set[str]:
    scripts = set()
    for char in text:
        if char.isalpha() and ord(char) > 127:
            scripts.add(unicodedata.name(char, "UNKNOWN").split()[0])
        elif char.isalpha():
            scripts.add("LATIN")
    return scripts


def _display_names(ctx: MailContext) -> list[str]:
    return [a.display_name for a in ctx.from_addresses if a.display_name]


# ---------------------------------------------------------------------------- signal groups


def identity_signals(ctx: MailContext) -> list[Signal]:
    signals: list[Signal] = []
    from_domain = ctx.from_domain
    registered = _registered(from_domain) if from_domain else ""
    for name in _display_names(ctx):
        for match in _EMAIL_IN_TEXT.finditer(name):
            if _registered(match.group(1).lower()) != registered:
                signals.append(
                    _signal(
                        "fake.display_name.email", S.MAJOR, 35,
                        "The display name shows an address that is not the sender",
                        detail=f"{name!r} is sent from {ctx.from_address.address}",
                        recommendation="Never put another e-mail address in the display name.",
                        location="From",
                    )
                )  # fmt: skip
                break
        for brand in _mentioned_brands(name):
            if from_domain and not _official(brand, from_domain):
                signals.append(
                    _signal(
                        "fake.display_name.brand", S.MAJOR, 30,
                        f"The display name claims to be {brand} but the domain is not",
                        detail=f"{name!r} <{ctx.from_address.address}>",
                        recommendation="Only use a brand name in the display name when sending "
                        "from the brand's own domain.",
                        location="From",
                    )
                )  # fmt: skip
                break
        if from_domain in FREEMAIL_DOMAINS and _ROLE_WORDS.search(name):
            signals.append(
                _signal(
                    "fake.from.freemail_role", S.MINOR, 15,
                    "An official-sounding sender name on a free mailbox",
                    detail=f"{name!r} <{ctx.from_address.address}>",
                    recommendation="Send official mail from your own domain.",
                    location="From",
                )
            )  # fmt: skip
    for value in ctx.header_values("Reply-To"):
        for address in parse_addresses(value):
            if not address.domain or not registered:
                continue
            if address.domain in FREEMAIL_DOMAINS and from_domain not in FREEMAIL_DOMAINS:
                signals.append(
                    _signal(
                        "fake.reply_to.freemail", S.MAJOR, 25,
                        "Replies go to a free mailbox, not to the sending domain",
                        detail=f"From {from_domain}, Reply-To {address.address}",
                        recommendation="Use a Reply-To on your own domain.",
                        location="Reply-To",
                    )
                )  # fmt: skip
            elif _registered(address.domain) != registered:
                signals.append(
                    _signal(
                        "fake.reply_to.mismatch", S.MINOR, 15,
                        "The Reply-To belongs to another domain than the sender",
                        detail=f"From {from_domain}, Reply-To {address.address}",
                        recommendation="Keep From and Reply-To on the same organisation domain.",
                        location="Reply-To",
                    )
                )  # fmt: skip
    return signals


def lookalike_signals(ctx: MailContext) -> list[Signal]:
    signals: list[Signal] = []
    domain = ctx.from_domain
    if domain:
        if any(label.startswith("xn--") for label in domain.split(".")):
            signals.append(
                _signal(
                    "fake.lookalike.punycode", S.MAJOR, 30,
                    "The sender domain is an internationalised (xn--) domain",
                    detail=domain, location="From",
                    recommendation="Look-alike domains are a phishing technique; use plain ASCII.",
                )
            )  # fmt: skip
        if len(_scripts(domain)) > 1:
            signals.append(
                _signal(
                    "fake.lookalike.mixed_script", S.MAJOR, 40,
                    "The sender domain mixes alphabets (homoglyph attack)",
                    detail=domain, location="From",
                    recommendation="Letters of different alphabets look alike but are different.",
                )
            )  # fmt: skip
        brand = impersonated_brand(domain)
        if brand:
            signals.append(
                _signal(
                    "fake.lookalike.sender", S.MAJOR, 40,
                    f"The sender domain imitates {brand}",
                    detail=domain, location="From",
                    recommendation=f"Only {brand}'s own domains may send as {brand}.",
                )
            )  # fmt: skip
    for name in _display_names(ctx):
        if len(_scripts(name)) > 1 and any(
            ord(c) > 127
            and c.isalpha()
            and unicodedata.name(c, "").startswith(("CYRILLIC", "GREEK"))
            for c in name
        ):
            signals.append(
                _signal(
                    "fake.lookalike.display_name", S.MAJOR, 30,
                    "The display name mixes Latin letters with look-alike letters",
                    detail=name, location="From",
                    recommendation="Use a single alphabet in the display name.",
                )
            )  # fmt: skip
            break
    hosts = {url_host(u if "://" in u else "http://" + u) for u in all_urls(ctx)}
    for host in sorted(h for h in hosts if h):
        brand = impersonated_brand(host)
        if brand:
            signals.append(
                _signal(
                    "fake.lookalike.link", S.MAJOR, 35,
                    f"A link goes to a domain that imitates {brand}",
                    detail=host,
                    recommendation=f"Link to the real domain of {brand}, or do not imitate it.",
                )
            )  # fmt: skip
            break
    return signals


def link_signals(ctx: MailContext) -> list[Signal]:
    signals: list[Signal] = []
    texts_brand: list[str] = []
    odd_login: list[str] = []
    for link in ctx.html_doc.links:
        href = link.href.strip()
        lowered = href.lower()
        if lowered.startswith(("data:", "javascript:", "vbscript:")):
            signals.append(
                _signal(
                    "fake.links.script_scheme", S.MAJOR, 40,
                    "A link runs code or embeds data instead of opening a page",
                    detail=href[:60],
                    recommendation="Links must be plain https:// URLs.",
                )
            )  # fmt: skip
            continue
        if not lowered.startswith(("http://", "https://")):
            continue
        host = url_host(href)
        for brand in _mentioned_brands(link.text):
            if host and not _official(brand, host):
                texts_brand.append(f"{link.text.strip()[:40]!r} -> {host}")
        tld = host.rpartition(".")[2]
        if tld in SUSPICIOUS_TLDS and _LOGIN_PATH.search(href):
            odd_login.append(host)
    if texts_brand:
        signals.append(
            _signal(
                "fake.links.brand_text", S.MAJOR, 30,
                "A link names a brand but goes to another domain",
                detail="; ".join(texts_brand[:3]),
                recommendation="Do not name a brand on a link that leaves the brand's domain.",
            )
        )  # fmt: skip
    if odd_login:
        signals.append(
            _signal(
                "fake.links.login_odd_tld", S.MAJOR, 25,
                "A login or verification link on a throw-away domain extension",
                detail=", ".join(sorted(set(odd_login))[:3]),
                recommendation="Host account pages on your main domain.",
            )
        )  # fmt: skip
    deep = sorted(
        {
            h
            for u in all_urls(ctx)
            if (h := url_host(u if "://" in u else "http://" + u))
            and not is_ip(h)
            and h.count(".") >= 4
        }
    )
    if deep:
        signals.append(
            _signal(
                "fake.links.deep_subdomain", S.MINOR, 10,
                "A link hides its domain behind a long chain of sub-domains",
                detail=deep[0],
                recommendation="Use short, readable link hosts.",
            )
        )  # fmt: skip
    return signals


def language_signals(ctx: MailContext) -> list[Signal]:
    text = f"{ctx.visible_text}\n{ctx.header('Subject') or ''}"
    plain = f"{ctx.text}\n{ctx.header('Subject') or ''}"
    signals: list[Signal] = []
    credential = _CREDENTIALS.search(text) or _CREDENTIALS.search(plain)
    urgency = _URGENCY.search(text) or _URGENCY.search(plain)
    if credential:
        signals.append(
            _signal(
                "fake.language.credentials", S.MAJOR, 25,
                "The message asks the reader to confirm or enter personal data",
                detail=credential.group(0), recommendation="Never ask for credentials by e-mail.",
            )
        )  # fmt: skip
    if urgency:
        signals.append(
            _signal(
                "fake.language.urgency", S.MINOR, 15,
                "The message threatens the reader or creates urgency",
                detail=urgency.group(0), recommendation="Avoid threats and deadlines.",
            )
        )  # fmt: skip
    if credential and urgency:
        signals.append(
            _signal(
                "fake.language.phishing_pattern", S.MAJOR, 15,
                "Threat plus request for credentials: the classic phishing pattern",
                recommendation="Do not combine a deadline with a request to log in.",
            )
        )  # fmt: skip
    money = _MONEY.search(text) or _MONEY.search(plain)
    if money:
        signals.append(
            _signal(
                "fake.language.scam", S.MINOR, 15,
                "The vocabulary of money scams (prizes, gift cards, crypto, transfers)",
                detail=money.group(0), recommendation="Avoid scam vocabulary.",
            )
        )  # fmt: skip
    if _GENERIC_GREETING.search(text):
        signals.append(
            _signal(
                "fake.language.generic_greeting", S.INFO, 5,
                "A generic greeting ('Dear customer') instead of the recipient's name",
                recommendation="Address the recipient by name when you know it.",
            )
        )  # fmt: skip
    if _QR_LURE.search(text):
        signals.append(
            _signal(
                "fake.language.qr_lure", S.MINOR, 20,
                "The message asks the reader to scan a QR code",
                detail="QR codes hide the destination from mail filters (quishing).",
                recommendation="Give a normal link instead of a QR code.",
            )
        )  # fmt: skip
    return signals


def forgery_signals(ctx: MailContext) -> list[Signal]:
    signals: list[Signal] = []
    from_domain, envelope = ctx.from_domain, ctx.envelope_domain
    message_id = (ctx.header("Message-ID") or "").strip("<> ").rpartition("@")[2].lower()
    registered = {_registered(d) for d in (from_domain, envelope, message_id) if d and "." in d}
    if len(registered) >= 3:
        signals.append(
            _signal(
                "fake.forgery.domains_unrelated", S.MINOR, 20,
                "The From, envelope and Message-ID domains have nothing in common",
                detail=f"From {from_domain}, envelope {envelope}, Message-ID {message_id}",
                recommendation="Send with one consistent organisation domain.",
            )
        )  # fmt: skip
    from_address = ctx.from_address.address.lower() if ctx.from_address else ""
    recipients = {a.lower() for a in ctx.rcpt_tos}
    if (
        from_address
        and recipients == {from_address}
        and envelope
        and _registered(envelope) != _registered(from_domain)
    ):
        signals.append(
            _signal(
                "fake.forgery.self_addressed", S.MINOR, 20,
                "The message is addressed to its own sender from another server",
                detail="Typical of spoofed 'your account was hacked' mail.",
                recommendation="Check that the sender is really the owner of the From address.",
            )
        )  # fmt: skip
    for value in ctx.header_values("Sender"):
        for address in parse_addresses(value):
            if (
                address.domain
                and from_domain
                and _registered(address.domain) != _registered(from_domain)
            ):
                signals.append(
                    _signal(
                        "fake.forgery.sender_header", S.MINOR, 10,
                        "The Sender header belongs to another domain than From",
                        detail=f"Sender {address.address}, From {from_domain}",
                        recommendation="Remove the Sender header or align it with From.",
                        location="Sender",
                    )
                )  # fmt: skip
    return signals


def attachment_signals(ctx: MailContext) -> list[Signal]:
    signals: list[Signal] = []
    files = ctx.parsed.attachments
    html_files = [f.filename for f in files if f.filename.lower().endswith(_ACTIVE_HTML)]
    if html_files:
        signals.append(
            _signal(
                "fake.attachments.html", S.MAJOR, 30,
                "An HTML attachment: the usual way to carry a fake login page",
                detail=", ".join(html_files[:3]),
                recommendation="Share a link or a PDF instead of an HTML file.",
            )
        )  # fmt: skip
    archives = [f.filename for f in files if f.filename.lower().endswith(_ARCHIVES)]
    if archives and _PASSWORD_MENTION.search(ctx.visible_text):
        signals.append(
            _signal(
                "fake.attachments.password_archive", S.MAJOR, 25,
                "An archive whose password is given in the message",
                detail=", ".join(archives[:3]),
                recommendation="Password-protected archives hide malware from scanners.",
            )
        )  # fmt: skip
    return signals


GROUPS: dict[str, Callable[[MailContext], list[Signal]]] = {
    "fake.identity": identity_signals,
    "fake.lookalike": lookalike_signals,
    "fake.links": link_signals,
    "fake.language": language_signals,
    "fake.forgery": forgery_signals,
    "fake.attachments": attachment_signals,
}

_cache: weakref.WeakKeyDictionary[MailContext, dict[str, list[Signal]]] = (
    weakref.WeakKeyDictionary()
)


def signals_of(ctx: MailContext, group: str) -> list[Signal]:
    """The signals of one group, computed once per message."""
    per_message = _cache.setdefault(ctx, {})
    if group not in per_message:
        per_message[group] = GROUPS[group](ctx)
    return per_message[group]


def all_signals(ctx: MailContext) -> list[Signal]:
    return [s for group in GROUPS for s in signals_of(ctx, group)]


def fakeness(signals: list[Signal]) -> int:
    """The 0-100 "fakeness" of a message: the sum of the weights of its signals, capped."""
    return min(100, sum(s.weight for s in signals))


# ---------------------------------------------------------------------------- the checks


def _register(group: str, description: str) -> None:
    def run(ctx: MailContext) -> Iterator[F]:
        for signal in signals_of(ctx, group):
            yield signal.finding

    run.__name__ = group.replace(".", "_")
    run.__doc__ = description
    check(group, category=CAT, section=SECTION_EXPERIMENTAL, description=description)(run)


_register("fake.identity", "The sender name or Reply-To lies about who sends the message")
_register("fake.lookalike", "Sender and link domains imitating a well-known brand")
_register("fake.links", "Link texts and targets that betray a phishing page")
_register("fake.language", "The vocabulary of phishing and scams")
_register("fake.forgery", "Sender addresses with nothing in common")
_register("fake.attachments", "Attachments typical of phishing kits")


@check(
    "fake.verdict",
    category=CAT,
    section=SECTION_EXPERIMENTAL,
    description="Adds the signs of a fake message up into a 0-100 'fakeness'",
)
def verdict(ctx: MailContext) -> Iterator[F]:
    """The overall verdict of the fake-mail detector."""
    signals = all_signals(ctx)
    score = fakeness(signals)
    if score < 15:
        return
    detail = f"fakeness {score}/100: " + ", ".join(s.finding.code for s in signals)
    if score >= 60:
        yield F(
            "fake.verdict.likely_fake", S.CRITICAL, "The message is very probably fake",
            detail=detail, recommendation="Treat it as phishing: fix every sign listed above.",
        )  # fmt: skip
    elif score >= 30:
        yield F(
            "fake.verdict.suspicious", S.MAJOR, "The message looks suspicious",
            detail=detail, recommendation="Fix the signs listed above.",
        )  # fmt: skip
    else:
        yield F(
            "fake.verdict.weak_signs", S.INFO, "A few weak signs of a fake message",
            detail=detail,
        )  # fmt: skip
