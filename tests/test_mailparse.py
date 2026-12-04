"""Parsing of raw messages: the edge cases that must never break the server."""

from __future__ import annotations

from types import SimpleNamespace

from conftest import make_message
from poubelmail.mailparse import (
    NULL_SENDER_BOX,
    _attachments,
    _header_value,
    box_name,
    parse_message,
    strip_html,
)


class TestHeaders:
    def test_falls_back_to_the_raw_value_when_a_header_cannot_be_parsed(self):
        class Broken:
            def header_fetch_parse(self, name, value):
                raise ValueError("boom")

        msg = SimpleNamespace(policy=Broken())
        assert _header_value(msg, "Subject", "  a \r\n  b  ") == "a b"

    def test_a_regular_header_is_decoded(self):
        parsed = parse_message(b"Subject: =?utf-8?q?caf=C3=A9?=\r\n\r\nbody")
        assert parsed.subject == "café"


class TestBodies:
    def test_unknown_charset_falls_back_to_a_lenient_decoding(self):
        raw = (
            b"Subject: x\r\nContent-Type: text/plain; charset=not-a-charset\r\n"
            b"Content-Transfer-Encoding: 8bit\r\n\r\ncaf\xc3\xa9 \xff"
        )
        parsed = parse_message(raw)
        assert parsed.text.startswith("café")

    def test_message_without_html_has_an_empty_html_body(self):
        assert parse_message(make_message().as_bytes()).html == ""

    def test_search_text_uses_the_html_when_there_is_no_text(self):
        raw = b"Subject: S\r\nContent-Type: text/html\r\n\r\n<p>Hello <b>World</b></p>"
        parsed = parse_message(raw)
        assert "hello world" in parsed.search_text


class TestAttachments:
    def test_attachment_without_a_filename_gets_a_generated_one(self):
        msg = make_message()
        msg.add_attachment(b"%PDF-1.4", maintype="application", subtype="pdf")
        (attachment,) = parse_message(msg.as_bytes()).attachments
        assert attachment.filename == "attachment-0.pdf"

    def test_attachment_with_an_unknown_type_has_no_extension(self):
        msg = make_message()
        msg.add_attachment(b"data", maintype="application", subtype="x-unknown-thing")
        (attachment,) = parse_message(msg.as_bytes()).attachments
        assert attachment.filename == "attachment-0"

    def test_embedded_message_is_kept_as_raw_bytes(self):
        msg = make_message()
        msg.add_attachment(make_message(subject="inner"))
        (attachment,) = parse_message(msg.as_bytes()).attachments
        assert attachment.content_type == "message/rfc822"
        assert b"Subject: inner" in attachment.data

    def test_unserializable_part_yields_empty_data(self):
        class Part:
            def get_content_type(self):
                return "message/rfc822"

            def get_payload(self, decode=False):
                return None

            def as_bytes(self):
                raise ValueError("boom")

            def get_filename(self):
                return "inner.eml"

        msg = SimpleNamespace(iter_attachments=lambda: iter([Part()]))
        (attachment,) = _attachments(msg)
        assert attachment.data == b""
        assert attachment.filename == "inner.eml"


class TestHelpers:
    def test_box_name_ignores_the_domain_and_the_case(self):
        assert box_name("<Alice@Example.COM>") == "alice"
        assert box_name('"Bob"@x.org') == "bob"
        assert box_name("carol") == "carol"

    def test_null_sender_goes_to_the_mailer_daemon_box(self):
        assert box_name("<>") == NULL_SENDER_BOX

    def test_strip_html_drops_scripts_styles_and_entities(self):
        markup = "<style>p{}</style><script>x()</script><p>a &amp; b</p>"
        assert strip_html(markup) == "a & b"
