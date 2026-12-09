"""The built-in quality checks: each case breaks one thing in a clean message."""

from __future__ import annotations

import time

import pytest

from poubelmail.quality import QualitySettings, analyze
from quality_helpers import (
    BODY,
    DOMAIN,
    HTML,
    NOW,
    clean_raw,
    codes,
    dkim_signed,
    make,
    run,
    severity_of,
    to_bytes,
)


def signed(**kwargs) -> bytes:
    return dkim_signed(to_bytes(make(**kwargs)))


def html_msg(markup: str, **kwargs) -> bytes:
    return signed(html=markup, **kwargs)


def wrap(inner: str) -> str:
    return (
        "<!DOCTYPE html><html><head><title>t</title></head><body><p>"
        "Hello Alice, your order 1234 has shipped and will arrive on Friday.</p>"
        f"{inner}</body></html>"
    )


def test_clean_message_gets_the_best_grade():
    report = run(clean_raw(html=HTML))
    assert (report.score, report.grade) == (100, "A")
    assert {f.severity.label for f in report.findings} == {"info"}
    assert set(report.providers) == {"gmail", "icloud", "outlook", "yahoo"}
    assert all(card.score == 100 for card in report.providers.values())


# (name, raw message, finding code, severity)
HEADER_CASES = [
    ("no-from", lambda: signed(drop=("From",)), "headers.from.missing", "critical"),
    ("no-date", lambda: signed(drop=("Date",)), "headers.date.missing", "major"),
    ("no-message-id", lambda: signed(drop=("Message-ID",)), "headers.message_id.missing", "major"),
    ("no-subject", lambda: signed(drop=("Subject",)), "headers.subject.missing", "major"),
    ("no-to", lambda: signed(drop=("To",)), "headers.to.missing", "minor"),
    (
        "bad-from",
        lambda: signed(headers={"From": "not an address"}),
        "headers.from.invalid",
        "critical",
    ),
    (
        "from-bare-address",
        lambda: signed(headers={"From": f"orders@{DOMAIN}"}),
        "headers.from.no_display_name",
        "minor",
    ),
    (
        "from-two-addresses",
        lambda: signed(headers={"From": f"A <a@{DOMAIN}>, B <b@{DOMAIN}>"}),
        "headers.from.multiple_addresses",
        "major",
    ),
    (
        "from-spoofed-name",
        lambda: signed(headers={"From": f'"ceo@{DOMAIN}" <x@{DOMAIN}>'}),
        "headers.from.display_name_address",
        "major",
    ),
    (
        "from-example-domain",
        lambda: signed(headers={"From": "Shop <orders@example.com>"}),
        "headers.from.reserved_domain",
        "major",
    ),
    (
        "from-local-domain",
        lambda: signed(headers={"From": "Shop <orders@myhost.local>"}),
        "headers.from.reserved_domain",
        "major",
    ),
    (
        "from-freemail",
        lambda: signed(headers={"From": "Shop <shop@yahoo.com>"}),
        "headers.from.freemail_domain",
        "major",
    ),
    (
        "from-noreply",
        lambda: signed(headers={"From": f"Shop <no-reply@{DOMAIN}>"}),
        "headers.from.no_reply",
        "minor",
    ),
    (
        "bad-reply-to",
        lambda: signed(headers={"Reply-To": "nobody"}),
        "headers.reply_to.invalid",
        "major",
    ),
    (
        "bad-date",
        lambda: signed(headers={"Date": "yesterday at noon"}),
        "headers.date.invalid",
        "major",
    ),
    (
        "date-no-tz",
        lambda: signed(headers={"Date": "Tue, 08 Dec 2026 12:09:00 -0000"}),
        "headers.date.no_timezone",
        "minor",
    ),
    (
        "date-future",
        lambda: signed(headers={"Date": "Wed, 09 Dec 2026 13:09:00 +0100"}),
        "headers.date.future",
        "major",
    ),
    (
        "date-old",
        lambda: signed(headers={"Date": "Mon, 01 Dec 2026 13:09:00 +0100"}),
        "headers.date.old",
        "minor",
    ),
    (
        "message-id-malformed",
        lambda: signed(headers={"Message-ID": "abc123"}),
        "headers.message_id.invalid",
        "major",
    ),
    (
        "message-id-localhost",
        lambda: signed(headers={"Message-ID": "<abc@localhost.localdomain>"}),
        "headers.message_id.bad_domain",
        "major",
    ),
    (
        "subject-caps",
        lambda: signed(headers={"Subject": "YOUR ORDER HAS SHIPPED NOW"}),
        "headers.subject.all_caps",
        "minor",
    ),
    (
        "subject-punctuation",
        lambda: signed(headers={"Subject": "Your order!!! has shipped"}),
        "headers.subject.punctuation",
        "minor",
    ),
    (
        "subject-long",
        lambda: signed(headers={"Subject": "Your order has shipped " * 6}),
        "headers.subject.too_long",
        "minor",
    ),
    (
        "subject-spam-word",
        lambda: signed(headers={"Subject": "Click here for your order"}),
        "headers.subject.spam_words",
        "minor",
    ),
    (
        "subject-spam-words",
        lambda: signed(headers={"Subject": "Free gift: act now, limited time"}),
        "headers.subject.spam_words",
        "major",
    ),
    (
        "subject-fake-reply",
        lambda: signed(headers={"Subject": "Re: your order"}),
        "headers.subject.fake_reply",
        "major",
    ),
    (
        "subject-emoji",
        lambda: signed(headers={"Subject": "Order shipped \U0001f389\U0001f389\U0001f389"}),
        "headers.subject.emoji",
        "minor",
    ),
    (
        "subject-empty",
        lambda: signed(headers={"Subject": " "}),
        "headers.subject.empty",
        "major",
    ),
]


@pytest.mark.parametrize(
    ("raw", "code", "severity"), [c[1:] for c in HEADER_CASES], ids=[c[0] for c in HEADER_CASES]
)
def test_header_checks(raw, code, severity):
    report = run(raw())
    assert code in codes(report), [f.code for f in report.findings]
    assert severity_of(report, code) == severity


def test_a_reply_with_references_is_not_a_fake_reply():
    raw = signed(headers={"Subject": "Re: your order", "In-Reply-To": f"<x@{DOMAIN}>"})
    assert "headers.subject.fake_reply" not in codes(run(raw))


def test_duplicate_headers():
    raw = signed()
    doubled = b"From: Other <o@" + DOMAIN.encode() + b">\r\nSubject: again\r\n" + raw
    report = run(doubled)
    assert severity_of(report, "headers.duplicate.from") == "critical"
    assert severity_of(report, "headers.duplicate.subject") == "major"


def test_unencoded_8bit_header_and_bare_newlines_and_long_lines():
    raw = signed()
    report = run(b"X-Name: caf\xc3\xa9\r\n" + raw)
    assert severity_of(report, "headers.unencoded_8bit") == "major"
    report = run(raw.replace(b"\r\n", b"\n"))
    assert severity_of(report, "headers.bare_newline") == "major"
    report = run(b"X-Long: " + b"a" * 1000 + b"\r\n" + raw)
    assert severity_of(report, "headers.line_too_long") == "major"
    report = run(
        b"X-Big: " + b"a" * 900 + b"\r\n" + (b"X-Big2: " + b"b" * 900 + b"\r\n") * 12 + raw
    )
    assert "headers.too_large" in codes(report)


def test_mime_version_missing():
    raw = signed().replace(b"MIME-Version: 1.0\r\n", b"")
    assert severity_of(run(raw), "headers.mime_version.missing") == "major"
    legacy = b"From: A <a@" + DOMAIN.encode() + b">\r\nTo: b@x.org\r\nSubject: hi\r\n\r\nhello\r\n"
    assert severity_of(run(legacy), "headers.mime_version.missing") == "minor"


def test_envelope_checks():
    report = run(signed(), mail_from="")
    assert severity_of(report, "envelope.null_sender") == "major"
    bounce = signed(headers={"Auto-Submitted": "auto-replied"})
    assert "envelope.null_sender" not in codes(run(bounce, mail_from=""))
    assert "envelope.invalid_sender" in codes(run(signed(), mail_from="bad sender"))
    many = [f"u{i}@example.net" for i in range(25)]
    assert "envelope.many_recipients" in codes(run(signed(), rcpt_tos=many))


def test_transport_checks_read_the_received_header_of_poubelmail():
    received = (
        b"Received: from localhost ([127.0.0.1]) by poubelmail.test with ESMTP; "
        b"Tue, 08 Dec 2026 13:09:00 +0100\r\n"
    )
    report = run(received + signed())
    assert severity_of(report, "transport.helo_not_fqdn") == "minor"
    assert severity_of(report, "transport.private_ip") == "info"
    assert severity_of(report, "transport.no_tls") == "info"
    good = b"Received: from mail.shop-example.io ([8.8.8.8]) by p.test with ESMTPS; x\r\n"
    assert "transport.helo_not_fqdn" not in codes(run(good + signed()))
    assert "transport.private_ip" not in codes(run(good + signed()))


# ---------------------------------------------------------------------------- DKIM


def test_unsigned_message():
    report = run(to_bytes(make()))
    assert severity_of(report, "auth.dkim.missing") == "major"
    assert severity_of(report, "auth.alignment.spf_only") == "minor"
    other = run(to_bytes(make()), mail_from="bounce@elsewhere.org")
    assert severity_of(other, "auth.alignment.none") == "critical"
    assert other.score <= 40


def test_dkim_variants():
    base = to_bytes(make())
    assert "auth.dkim.invalid" in codes(
        run(
            base.replace(b"Subject", b"X-Subject", 0) and b"DKIM-Signature: v=1; d=x.org\r\n" + base
        )
    )
    assert (
        severity_of(run(dkim_signed(base, algorithm="rsa-sha1")), "auth.dkim.weak_algorithm")
        == "major"
    )
    assert (
        severity_of(run(dkim_signed(base, headers="to:subject")), "auth.dkim.from_not_signed")
        == "critical"
    )
    assert (
        severity_of(run(dkim_signed(base, headers="from")), "auth.dkim.headers_unsigned") == "minor"
    )
    assert (
        severity_of(run(dkim_signed(base, extra="; l=10")), "auth.dkim.body_length_limit")
        == "major"
    )
    assert (
        severity_of(
            run(dkim_signed(base, canonicalization="simple/simple")),
            "auth.dkim.simple_canonicalization",
        )
        == "minor"
    )
    assert severity_of(run(dkim_signed(base, extra="; x=1000")), "auth.dkim.expired") == "critical"
    assert (
        severity_of(run(dkim_signed(base, corrupt_body_hash=True)), "auth.dkim.body_hash_mismatch")
        == "critical"
    )
    assert (
        severity_of(run(dkim_signed(base, algorithm="foo-sha256")), "auth.dkim.invalid")
        == "critical"
    )


def test_dkim_body_hash_is_verified_for_both_canonicalizations():
    for canon in ("relaxed/relaxed", "simple/simple", "relaxed/simple", "simple/relaxed"):
        raw = dkim_signed(to_bytes(make()), canonicalization=canon)
        assert "auth.dkim.body_hash_mismatch" not in codes(run(raw)), canon
    tampered = dkim_signed(to_bytes(make())).replace(b"Friday", b"Monday!")
    assert "auth.dkim.body_hash_mismatch" in codes(run(tampered))


def test_relaxed_canonicalization_ignores_whitespace_changes():
    raw = dkim_signed(to_bytes(make()))
    reflowed = raw.replace(b"Hello Alice,", b"Hello   Alice,  ")
    assert "auth.dkim.body_hash_mismatch" not in codes(run(reflowed))
    simple = dkim_signed(to_bytes(make()), canonicalization="simple/simple")
    assert "auth.dkim.body_hash_mismatch" in codes(
        run(simple.replace(b"Hello Alice,", b"Hello  Alice,"))
    )


@pytest.mark.parametrize(
    ("signing_domain", "mail_from", "expected"),
    [
        (DOMAIN, f"b@{DOMAIN}", None),
        (f"mail.{DOMAIN}", "b@other.org", None),  # sub-domain: relaxed alignment
        ("esp.net", f"b@{DOMAIN}", "auth.alignment.spf_only"),
        ("esp.net", "b@esp.net", "auth.alignment.none"),
    ],
)
def test_alignment(signing_domain, mail_from, expected):
    raw = dkim_signed(to_bytes(make()), domain=signing_domain)
    found = {c for c in codes(run(raw, mail_from=mail_from)) if c.startswith("auth.alignment")}
    assert found == ({expected} if expected else set())
    if expected == "auth.alignment.none":
        assert severity_of(run(raw, mail_from=mail_from), expected) == "critical"


# ---------------------------------------------------------------------------- MIME / content


def test_html_only_message_has_no_text_part():
    report = run(signed(body=None, html=HTML))
    assert severity_of(report, "mime.no_text_part") == "major"


def test_empty_message():
    assert severity_of(run(signed(body="")), "mime.no_body") == "critical"
    assert severity_of(run(signed(body="ok")), "content.text_too_short") == "major"


def test_alternatives_must_agree():
    other = wrap("<p>Lorem ipsum dolor sit amet consectetur adipiscing elit sed eiusmod</p>")
    other = other.replace(
        "Hello Alice, your order 1234 has shipped and will arrive on Friday.",
        "Casino jackpot winners wanted today everybody",
    )
    report = run(signed(html=other))
    assert "mime.alternative_mismatch" in codes(report)
    assert "mime.alternative_mismatch" not in codes(run(signed(html=HTML)))


def test_alternative_order_and_defects_and_charsets():
    raw = to_bytes(make(html=HTML))
    boundary_marker = raw.split(b'boundary="')[1].split(b'"')[0]
    # html part first
    text_start = raw.index(b"--" + boundary_marker + b"\r\n")
    parts = raw[text_start:].split(b"--" + boundary_marker)
    swapped = (
        raw[:text_start]
        + b"--"
        + boundary_marker
        + parts[2]
        + b"--"
        + boundary_marker
        + parts[1]
        + b"--"
        + boundary_marker
        + b"--\r\n"
    )
    assert "mime.alternative_order" in codes(run(dkim_signed(swapped)))
    broken = raw.replace(b"--" + boundary_marker + b"--", b"")
    assert severity_of(run(dkim_signed(broken)), "mime.defect") == "major"


def _text_message(headers: bytes, body: bytes) -> bytes:
    start = (
        b"From: Shop <orders@" + DOMAIN.encode() + b">\r\nTo: alice@example.net\r\n"
        b"Subject: Your order 1234 has shipped\r\nDate: Tue, 08 Dec 2026 13:09:00 +0100\r\n"
        b"Message-ID: <a@" + DOMAIN.encode() + b">\r\nMIME-Version: 1.0\r\n"
    )
    return dkim_signed(start + headers + b"\r\n\r\n" + body)


def test_charset_problems():
    body = (
        "Bonjour, votre commande est expédiée et arrivera vendredi à l'adresse indiquée.".encode()
    )
    missing = run(
        _text_message(b"Content-Type: text/plain\r\nContent-Transfer-Encoding: 8bit", body)
    )
    assert severity_of(missing, "mime.charset.missing") == "major"
    unknown = run(
        _text_message(
            b"Content-Type: text/plain; charset=klingon\r\nContent-Transfer-Encoding: 8bit", body
        )
    )
    assert severity_of(unknown, "mime.charset.unknown") == "major"
    wrong = run(
        _text_message(
            b"Content-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: 8bit", body
        )
    )
    assert severity_of(wrong, "mime.charset.mismatch") == "major"
    seven = run(
        _text_message(
            b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit", body
        )
    )
    assert severity_of(seven, "mime.encoding.7bit_8bit") == "major"


def test_base64_ascii_text_and_long_body_lines():
    import base64

    encoded = base64.encodebytes(BODY.encode()).replace(b"\n", b"\r\n")
    report = run(
        _text_message(
            b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64", encoded
        )
    )
    assert severity_of(report, "mime.encoding.base64_text") == "minor"
    long_line = run(
        _text_message(
            b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit",
            b"a" * 1100,
        )
    )
    assert severity_of(long_line, "mime.line_too_long") == "major"


def test_utf8_body_in_quoted_printable_is_fine():
    report = run(signed(body="Bonjour, votre commande est expédiée et arrivera vendredi à Paris."))
    assert not [c for c in codes(report) if c.startswith("mime.")]


# ---------------------------------------------------------------------------- attachments


@pytest.mark.parametrize(
    ("filename", "data", "mime", "code", "severity"),
    [
        ("setup.exe", b"data", "application/octet-stream", "attachments.executable", "critical"),
        ("photo.jpg", b"MZ\x90\x00 pe", "image/jpeg", "attachments.executable", "critical"),
        ("invoice.pdf.scr", b"x", "application/octet-stream", "attachments.executable", "critical"),
        ("invoice.pdf.zip", b"x", "application/zip", "attachments.double_extension", "critical"),
        ("budget.xlsm", b"x", "application/vnd.ms-excel", "attachments.macro_document", "major"),
        ("form.html", b"<html>", "text/html", "attachments.web_document", "major"),
        ("files.zip", b"PK", "application/zip", "attachments.archive", "minor"),
        ("report.pdf", b"%PDF", "application/octet-stream", "attachments.generic_type", "minor"),
        ("empty.pdf", b"", "application/pdf", "attachments.empty", "minor"),
    ],
)
def test_attachment_checks(filename, data, mime, code, severity):
    report = run(signed(attachments=[(filename, data, mime)]))
    assert severity_of(report, code) == severity


def test_attachment_only_message_and_too_many():
    report = run(signed(body="", attachments=[("a.pdf", b"%PDF-1", "application/pdf")]))
    assert severity_of(report, "attachments.no_body_text") == "major"
    many = [(f"f{i}.pdf", b"%PDF-1", "application/pdf") for i in range(11)]
    assert "attachments.too_many" in codes(run(signed(attachments=many)))
    assert "attachments.executable" not in codes(
        run(signed(attachments=[("a.pdf", b"%PDF", "application/pdf")]))
    )


def test_message_sizes():
    big = signed(attachments=[("a.pdf", b"%PDF" + b"x" * 11_000_000, "application/pdf")])
    assert severity_of(run(big), "size.large") == "minor"
    huge = signed(attachments=[("a.pdf", b"%PDF" + b"x" * 26_000_000, "application/pdf")])
    assert severity_of(run(huge), "size.too_large") == "critical"
    assert (
        severity_of(run(signed(html=wrap("<p>" + "word " * 22000 + "</p>"))), "size.html_large")
        == "minor"
    )


# ---------------------------------------------------------------------------- HTML


def test_html_validity():
    assert "html.malformed" not in codes(run(html_msg(HTML)))
    minor = run(html_msg(wrap("<div><span>text</div>")))
    assert severity_of(minor, "html.malformed") == "minor"
    major = run(html_msg(wrap("<div><span><b><i>x</div></a></p></u>")))
    assert severity_of(major, "html.malformed") == "major"
    assert "html.incomplete_document" in codes(
        run(html_msg("<p>Hello Alice, your order 1234 shipped, it arrives on Friday.</p>"))
    )
    assert "html.incomplete_document" not in codes(run(html_msg(HTML)))


@pytest.mark.parametrize(
    ("inner", "code", "severity"),
    [
        ("<script>alert(1)</script>", "html.script", "critical"),
        ('<iframe src="https://shop-example.io/x"></iframe>', "html.embedded_object", "critical"),
        ('<object data="x"></object>', "html.embedded_object", "critical"),
        ('<form action="https://shop-example.io"><input name="a"></form>', "html.form", "major"),
        ('<a href="javascript:alert(1)">go</a>', "html.javascript_url", "critical"),
        (
            '<meta http-equiv="refresh" content="0;url=https://x.io">',
            "html.meta_refresh",
            "critical",
        ),
        ('<a href="https://shop-example.io" onclick="x()">go</a>', "html.event_handlers", "major"),
        (
            '<link rel="stylesheet" href="https://shop-example.io/a.css">',
            "html.external_stylesheet",
            "major",
        ),
        ("<style>@import url(x.css);</style>", "html.external_stylesheet", "major"),
        ('<base href="https://shop-example.io/">', "html.base_tag", "major"),
        ('<video src="x.mp4"></video>', "html.media_tags", "minor"),
        ('<p style="display:none">short preheader</p>', "html.hidden_text", "minor"),
        ('<p style="font-size:0">' + "keyword " * 30 + "</p>", "html.hidden_text", "major"),
        (
            '<p style="color:#ffffff;background-color:#ffffff">hidden</p>',
            "html.hidden_text",
            "minor",
        ),
        ('<img src="https://shop-example.io/a.png">', "html.images.no_alt", "minor"),
        ('<img alt="a" src="data:image/png;base64,AAAA">', "html.images.data_uri", "major"),
        ('<img alt="a" src="http://shop-example.io/a.png">', "html.images.http", "minor"),
        ('<img alt="a" src="images/a.png">', "html.images.relative", "major"),
        ('<img alt="a" src="cid:logo@x">', "html.images.cid_missing", "major"),
        (
            '<img alt="" width="1" height="1" src="https://shop-example.io/t.gif">',
            "html.images.tracking_pixel",
            "minor",
        ),
        ('<a href="https://bit.ly/abc">track</a>', "html.links.shortener", "major"),
        ('<a href="http://192.0.2.1/x">track</a>', "html.links.ip_address", "major"),
        (
            '<a href="https://paypal.com@evil.example.org/">track</a>',
            "html.links.userinfo",
            "critical",
        ),
        ('<a href="https://intranet.local/x">track</a>', "html.links.non_public_host", "major"),
        ('<a href="http://shop-example.io/x">track</a>', "html.links.http", "minor"),
        ('<a href="https://xn--pypal-4ve.com/">track</a>', "html.links.punycode", "minor"),
        ('<a href="#">track</a>', "html.links.empty", "minor"),
        (
            '<a href="https://evil.org/x">https://www.paypal.com/login</a>',
            "html.links.deceptive",
            "major",
        ),
    ],
)
def test_html_checks(inner, code, severity):
    report = run(html_msg(wrap(inner)))
    assert code in codes(report), [f.code for f in report.findings]
    assert severity_of(report, code) == severity


def test_harmless_html_is_not_flagged():
    inner = (
        '<a href="https://www.shop-example.io/orders/1234">https://shop-example.io/orders/1234</a>'
        '<img alt="logo" src="https://shop-example.io/logo.png" width="120" height="40">'
        '<p style="color:#333333">fine</p>'
    )
    report = run(html_msg(wrap(inner)))
    assert not [c for c in codes(report) if c.startswith("html.")], codes(report)


def test_image_only_html():
    only = "<!DOCTYPE html><html><head><title>t</title></head><body><img alt='a' src='https://shop-example.io/a.png'></body></html>"
    assert "html.images.image_only" in codes(
        run(signed(html=only, body="Hello Alice, view this mail online please."))
    )


def test_urls_in_text_part_are_checked_too():
    report = run(
        signed(body="Hello Alice, your parcel: https://bit.ly/xyz and http://10.0.0.5/a ok")
    )
    assert {"html.links.shortener", "html.links.ip_address"} <= codes(report)


def test_wording():
    spam = "Congratulations! You have won a free gift, click here, act now, limited time offer!!!"
    report = run(signed(body=spam))
    assert severity_of(report, "content.spam_phrases") == "major"
    assert "content.exclamations" in codes(report)
    shouting = "THIS IS A VERY IMPORTANT MESSAGE ABOUT YOUR ORDER, READ IT NOW OR LOSE IT"
    assert "content.all_caps" in codes(run(signed(body=shouting)))
    assert "content.spam_phrases" not in codes(run(signed()))


# ---------------------------------------------------------------------------- unsubscribe


def test_transactional_mail_needs_no_unsubscribe():
    report = run(clean_raw())
    assert report.mail_type == "transactional"
    assert "unsubscribe.detected_transactional" in codes(report)
    assert not [c for c in codes(report) if c.startswith("unsubscribe.m")]


def test_bulk_mail_is_detected_and_needs_unsubscribe_headers():
    raw = signed(body=BODY + "\nTo unsubscribe from this newsletter click the link below.\n")
    report = run(raw)
    assert report.mail_type == "bulk"
    assert "unsubscribe.detected_bulk" in codes(report)
    assert severity_of(report, "unsubscribe.missing_header") == "major"
    forced = run(clean_raw(), mail_type="bulk")
    assert forced.mail_type == "bulk"
    assert report.mail_type_requested == "auto"
    assert severity_of(forced, "unsubscribe.link.missing") == "major"
    assert run(raw, mail_type="transactional").mail_type == "transactional"


ALL_SIGNED = "from:to:subject:date:message-id:mime-version:list-unsubscribe:list-unsubscribe-post"


def _bulk(
    headers: dict[str, str],
    signed_headers: str = ALL_SIGNED,
):
    msg = make(body=BODY + "\nUnsubscribe: https://shop-example.io/u/1\n", headers=headers)
    return dkim_signed(to_bytes(msg), headers=signed_headers)


GOOD_UNSUB = {
    "List-Unsubscribe": f"<https://{DOMAIN}/u/1>, <mailto:unsub@{DOMAIN}>",
    "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
}


def test_well_configured_bulk_mail_is_clean():
    report = run(_bulk(GOOD_UNSUB))
    assert not [c for c in codes(report) if c.startswith("unsubscribe.") and "detected" not in c], (
        codes(report)
    )


@pytest.mark.parametrize(
    ("headers", "signed_headers", "code"),
    [
        ({"List-Unsubscribe": f"<https://{DOMAIN}/u/1>"}, None, "unsubscribe.missing_one_click"),
        ({"List-Unsubscribe": "https://x.io/u"}, None, "unsubscribe.invalid_header"),
        (
            {
                "List-Unsubscribe": "<ftp://x.io/u>",
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
            },
            None,
            "unsubscribe.invalid_header",
        ),
        (
            {
                "List-Unsubscribe": f"<http://{DOMAIN}/u/1>",
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
            },
            None,
            "unsubscribe.insecure_url",
        ),
        ({**GOOD_UNSUB, "List-Unsubscribe-Post": "Yes"}, None, "unsubscribe.one_click_invalid"),
        (
            {
                "List-Unsubscribe": f"<mailto:u@{DOMAIN}>",
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
            },
            None,
            "unsubscribe.one_click_invalid",
        ),
        (
            GOOD_UNSUB,
            "from:to:subject:date:message-id:mime-version",
            "unsubscribe.one_click_unsigned",
        ),
    ],
)
def test_unsubscribe_problems(headers, signed_headers, code):
    kwargs = {"signed_headers": signed_headers} if signed_headers else {}
    report = run(_bulk(headers, **kwargs))
    assert severity_of(report, code) in ("major", "minor")
    assert code in codes(report)


def test_the_received_time_is_the_reference_for_dates():
    raw = signed(headers={"Date": "Mon, 07 Dec 2026 12:09:00 +0000"})
    assert "headers.date.old" not in codes(run(raw))
    late = analyze(raw, mail_from=f"b@{DOMAIN}", received_at=NOW + 5 * 86400)
    assert "headers.date.old" in codes(late)
    assert time.time() > NOW


# ---------------------------------------------------------------------------- unsubscribe link

UNSUB_URL = f"https://{DOMAIN}/unsubscribe/abc123"


def unsub_codes(html=None, body=BODY, headers=None, mail_type="bulk"):
    msg = make(html=html, body=body, headers=headers or {})
    return {
        c
        for c in codes(run(to_bytes(msg), mail_type=mail_type))
        if c.startswith("unsubscribe.link")
    }


class TestUnsubscribeLink:
    def test_transactional_mail_needs_no_link(self):
        assert not unsub_codes(mail_type="transactional")

    def test_html_link(self):
        link = f'<a href="{UNSUB_URL}">Unsubscribe</a>'
        html = f"<html><body><p>Hi there friends</p>{link}</body></html>"
        text = f"Hi there friends\nUnsubscribe: {UNSUB_URL}\n"
        assert not unsub_codes(html=html, body=text)

    def test_missing_link(self):
        found = unsub_codes()
        assert found == {"unsubscribe.link.missing"}

    def test_the_word_without_a_link(self):
        found = unsub_codes(body=BODY + "\nIf you wish to unsubscribe, reply to this mail.\n")
        assert found == {"unsubscribe.link.not_a_link"}

    def test_link_on_the_line_below_the_word(self):
        body = f"{BODY}\nTo unsubscribe from this list, click here:\n{UNSUB_URL}\n"
        assert not unsub_codes(body=body)

    def test_a_url_that_is_not_an_unsubscribe_link(self):
        body = f"{BODY}\nSee our site https://{DOMAIN}/shop and unsubscribe by replying.\n"
        # the URL is on the same line as the word: it counts, so the line must be separate
        assert unsub_codes(body=body) == set()
        body = f"{BODY}\nSee our site https://{DOMAIN}/shop\n\n\nTo unsubscribe: reply STOP.\n"
        assert unsub_codes(body=body) == {"unsubscribe.link.not_a_link"}

    def test_link_recognised_by_its_address_only(self):
        html = f'<html><body><p>Hello friends</p><a href="https://{DOMAIN}/optout/9">here</a>'
        html += "</body></html>"
        assert "unsubscribe.link.missing" not in unsub_codes(
            html=html, body=f"Hello friends\nhttps://{DOMAIN}/optout/9\n"
        )

    @pytest.mark.parametrize(
        "text",
        [
            "{{unsubscribe_url}}",
            "%unsubscribe_link%",
            "*|UNSUB|*",
            "${unsubscribe_url}",
            "[unsubscribe_url]",
            "<%= unsubscribe_url %>",
            "{% unsubscribe %}",
        ],
    )
    def test_unreplaced_template_variables(self, text):
        body = f"{BODY}\nTo stop receiving these mails: {text}\n"
        assert "unsubscribe.link.placeholder" in unsub_codes(body=body)

    def test_empty_unsubscribe_link(self):
        for href in ("#", "", "javascript:void(0)"):
            html = f'<html><body><p>Hello</p><a href="{href}">Unsubscribe</a></body></html>'
            assert "unsubscribe.link.placeholder" in unsub_codes(html=html, body="Hello\n")

    def test_link_missing_in_one_part(self):
        html = (
            f'<html><body><p>Hello friends</p><a href="{UNSUB_URL}">Unsubscribe</a></body></html>'
        )
        assert "unsubscribe.link.missing_in_text" in unsub_codes(html=html, body="Hello friends\n")
        html = "<html><body><p>Hello friends, nothing to see</p></body></html>"
        found = unsub_codes(html=html, body=f"Hello friends\nUnsubscribe: {UNSUB_URL}\n")
        assert "unsubscribe.link.missing_in_html" in found

    def test_insecure_link(self):
        body = f"{BODY}\nUnsubscribe: http://{DOMAIN}/u/1\n"
        assert "unsubscribe.link.insecure" in unsub_codes(body=body)
        both = f"{BODY}\nUnsubscribe: http://{DOMAIN}/u/1 or https://{DOMAIN}/u/1\n"
        assert "unsubscribe.link.insecure" not in unsub_codes(body=both)

    def test_mailto_is_accepted(self):
        body = f"{BODY}\nUnsubscribe: mailto:stop@{DOMAIN}?subject=stop\n"
        assert not unsub_codes(body=body)

    def test_header_and_body_on_different_domains(self):
        body = f"{BODY}\nUnsubscribe: {UNSUB_URL}\n"
        header = {"List-Unsubscribe": "<https://other-service.net/u/1>"}
        assert "unsubscribe.link.host_mismatch" in unsub_codes(body=body, headers=header)
        header = {"List-Unsubscribe": f"<https://news.{DOMAIN}/u/1>"}
        assert "unsubscribe.link.host_mismatch" not in unsub_codes(body=body, headers=header)

    def test_french_and_german_wording(self):
        assert not unsub_codes(body=f"{BODY}\nSe désabonner : {UNSUB_URL}\n")
        assert not unsub_codes(body=f"{BODY}\nAbbestellen: https://{DOMAIN}/abbestellen/1\n")

    def test_the_providers_keep_it_major(self):
        report = run(to_bytes(make()), mail_type="bulk")
        for name in ("gmail", "yahoo", "icloud"):
            assert severity_of(report, "unsubscribe.link.missing", name) == "major"

    def test_it_can_be_disabled(self):
        settings = QualitySettings(disabled_checks=["unsubscribe.link"])
        report = run(to_bytes(make()), mail_type="bulk", settings=settings)
        assert "unsubscribe.link.missing" not in codes(report)
