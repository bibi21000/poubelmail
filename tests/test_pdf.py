"""PDF export: the pdfexport module, the REST endpoints, the Python client."""

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import datetime, timezone

import pytest

from poubelmail import pdfexport, web
from poubelmail.mailparse import AttachmentData, ParsedMessage, parse_message
from poubelmail.pdfexport import PdfEntry, PdfOptions, build_pdf, parse_sections
from poubelmail.quality import analyze
from poubelmail.storage import StoredMessage
from poubelmail.web import detail_dict
from poubelmail_client import PoubelmailClient, PoubelmailError
from quality_helpers import DOMAIN, HTML, make, to_bytes

pytestmark = pytest.mark.skipif(not pdfexport.available(), reason="reportlab is not installed")

PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108020000009077"
    "53de0000000c4944415408d763f8ffff3f0005fe02fea7ee1b3e0000000049454e44ae426082"
)


def pdf_text(data: bytes) -> str:
    """The text of a PDF (needs pdftotext; the callers skip otherwise)."""
    return subprocess.run(
        ["pdftotext", "-layout", "-", "-"], input=data, capture_output=True, check=True
    ).stdout.decode()


needs_pdftotext = pytest.mark.skipif(shutil.which("pdftotext") is None, reason="no pdftotext")


def pages(data: bytes) -> int:
    return len(re.findall(rb"/Type\s*/Page\b", data))


def entry(
    msg=None, *, quality: bool = True, box: str = "alice", message_id: int = 1, **kw
) -> PdfEntry:
    msg = msg if msg is not None else make(html=HTML)
    raw = to_bytes(msg)
    parsed = parse_message(raw)
    stored = StoredMessage(
        id=message_id,
        box=box,
        received_at=1796731800.0 + message_id,
        kind="message",
        mail_from=f"orders@{DOMAIN}",
        rcpt_to="alice@example.net",
        rcpt_tos=["alice@example.net"],
        subject=str(msg["Subject"] or ""),
        from_header=str(msg["From"] or ""),
        to_header=str(msg["To"] or ""),
        size=len(raw),
        attachments=len(parsed.attachments),
        raw=raw,
    )
    report = None
    if quality:
        report = analyze(raw, mail_from=stored.mail_from, rcpt_tos=stored.rcpt_tos).to_dict()
    return PdfEntry(detail_dict(stored, parsed), report, parsed.attachments, **kw)


def rejected_entry() -> PdfEntry:
    stored = StoredMessage(
        id=9,
        box="alice",
        received_at=1796731800.0,
        kind="rejected",
        mail_from="s@x.org",
        rcpt_to="n@x",
        rcpt_tos=["n@x"],
        smtp_code=550,
        smtp_reply="no such user",
    )
    return PdfEntry(detail_dict(stored, ParsedMessage()))


class TestSections:
    def test_all_by_default(self):
        assert parse_sections(None) == frozenset(pdfexport.SECTIONS)
        assert parse_sections("  ") == frozenset(pdfexport.SECTIONS)
        assert parse_sections("ALL") == frozenset(pdfexport.SECTIONS)

    def test_subset(self):
        assert parse_sections("Raw, text") == frozenset({"raw", "text"})

    def test_unknown_section(self):
        with pytest.raises(ValueError, match=r"unknown PDF section.*nope"):
            parse_sections("text,nope")


class TestBuild:
    def test_single_message(self):
        data = build_pdf([entry()])
        assert data.startswith(b"%PDF-")
        assert pages(data) >= 1

    def test_nothing_to_export(self):
        with pytest.raises(ValueError, match="no message"):
            build_pdf([])

    def test_without_reportlab(self, monkeypatch):
        monkeypatch.setattr(pdfexport, "_HAS_REPORTLAB", False)
        assert not pdfexport.available()
        with pytest.raises(pdfexport.PdfUnavailableError, match="poubelmail\\[pdf\\]"):
            build_pdf([entry()])

    @needs_pdftotext
    def test_content_of_a_single_message(self):
        text = pdf_text(build_pdf([entry()]))
        for expected in (
            "Your order 1234 has shipped",
            "Headers",
            "Text part",
            "HTML part (source)",
            "Raw message",
            "Quality report",
            "Gmail",
            "Message-ID",
            f"orders@{DOMAIN}",
        ):
            assert expected in text
        assert "Summary" not in text

    @needs_pdftotext
    def test_several_messages_have_a_summary_and_chapters(self):
        entries = [
            entry(make(headers={"Subject": "First one"}), message_id=1),
            entry(make(headers={"Subject": "Second one"}), message_id=2, quality=False),
        ]
        data = build_pdf(entries, options=PdfOptions(title="My export"))
        text = pdf_text(data)
        assert "My export" in text
        assert "2 message(s)" in text
        assert "First one" in text
        assert "Second one" in text
        assert pages(data) > pages(build_pdf(entries[:1]))
        assert b"/Outlines" in data  # bookmarks

    @needs_pdftotext
    def test_sections_restrict_the_content(self):
        data = build_pdf([entry()], options=PdfOptions(sections=frozenset({"text"})))
        text = pdf_text(data)
        assert "Text part" in text
        for absent in ("Raw message", "Quality report", "HTML part", "Attachments"):
            assert absent not in text

    @needs_pdftotext
    def test_empty_parts_say_so(self):
        msg = make(body="", html=None, drop=("Subject",))
        text = pdf_text(build_pdf([entry(msg, quality=False)]))
        assert "(no subject)" in text
        assert "No HTML part." in text
        assert "No attachment." in text

    @needs_pdftotext
    def test_message_without_headers(self):
        item = entry()
        item.detail["headers"] = []
        assert "No header." in pdf_text(build_pdf([item]))

    @needs_pdftotext
    def test_raw_is_truncated(self):
        msg = make(body="x" * 5000)
        item = entry(msg, quality=False)
        text = pdf_text(build_pdf([item], options=PdfOptions(raw_limit=300)))
        assert "Raw message cut after 300 characters" in text
        full = pdf_text(build_pdf([item], options=PdfOptions(raw_limit=0)))
        assert "Raw message cut" not in full

    @needs_pdftotext
    def test_rejected_record(self):
        text = pdf_text(build_pdf([rejected_entry()]))
        assert "Rejected" in text
        assert "550 no such user" in text
        assert "has no content" in text

    @needs_pdftotext
    def test_unicode_text_and_missing_glyphs(self):
        msg = make(
            body="Café été Привет Ελληνικά 日本語\x00\x07\ttab", headers={"Subject": "Résumé ✓"}
        )
        text = pdf_text(build_pdf([entry(msg, quality=False)]))
        assert "Café été" in text
        assert "Привет" in text
        assert "\x07" not in text

    @needs_pdftotext
    def test_quality_failures_and_disabled_checks_are_listed(self):
        item = entry()
        assert item.quality is not None
        item.quality.pop("checks")  # a report without the per-check results (older format)
        item.quality["checks_failed"] = {"x.y": "boom"}
        item.quality["checks_disabled"] = ["a.b", "c.d"]
        text = pdf_text(build_pdf([item]))
        assert "Checks that failed" in text
        assert "x.y: boom" in text
        assert "Checks not run" in text
        assert "a.b, c.d" in text

    @needs_pdftotext
    def test_every_check_is_listed_with_a_success_or_fail_marker(self):
        item = entry()
        assert item.quality is not None
        checks = item.quality["checks"]
        assert checks
        checks[0].update(status="fail", passed=False, severity="major", codes=["x.bad"])
        checks[1].update(status="error", passed=False, error="boom", codes=[])
        checks[2].update(status="skipped", passed=False, codes=[])
        text = pdf_text(build_pdf([item]))
        assert "All the checks" in text
        assert f"{len(checks)} checks" in text
        for c in checks:
            assert c["id"] in text
        assert text.count("SUCCESS") >= 1
        assert "FAIL" in text
        assert "ERROR" in text
        assert "SKIPPED" in text
        assert "x.bad" in text
        assert "boom" in text

    def test_markers_fall_back_to_words_without_the_glyphs(self, monkeypatch):
        builder = pdfexport._Builder(PdfOptions(), pdfexport._load_fonts(), 400)
        assert "\u2713" in builder.tick("success") or "SUCCESS" in builder.tick("success")
        monkeypatch.setattr(
            builder, "clean", lambda text, font=None: str(text).replace("\u2717", "?")
        )
        marker = builder.tick("fail")
        assert "FAIL" in marker
        assert "\u2717" not in marker
        assert "WEIRD" in builder.tick("weird")

    @needs_pdftotext
    def test_legacy_quality_reports_without_the_check_list(self):
        for key, value, expected in (
            ("checks_failed", {"x.y": "boom"}, "x.y: boom"),
            ("checks_disabled", ["a.b"], "a.b"),
        ):
            item = entry()
            assert item.quality is not None
            item.quality.pop("checks")
            item.quality["checks_failed"] = {}
            item.quality["checks_disabled"] = []
            item.quality[key] = value
            assert expected in pdf_text(build_pdf([item]))

    @needs_pdftotext
    def test_clean_report_has_nothing_to_report(self):
        item = entry()
        assert item.quality is not None
        for card in [item.quality, *item.quality["providers"].values()]:
            card["findings"] = []
            card["recommendations"] = []
            card["guidelines"] = []
        assert "Nothing to report." in pdf_text(build_pdf([item]))

    def test_generated_at_is_in_the_summary(self):
        when = datetime(2030, 1, 2, 3, 4, tzinfo=timezone.utc)
        entries = [entry(message_id=1), entry(message_id=2)]
        data = build_pdf(entries, generated_at=when)
        if shutil.which("pdftotext"):
            assert "2030-01-02 03:04 UTC" in pdf_text(data)


class TestAttachments:
    def attachments_entry(self, *files):
        msg = make(attachments=list(files))
        return entry(msg, quality=False)

    @needs_pdftotext
    def test_listed_with_hash_and_previewed(self):
        item = self.attachments_entry(
            ("pixel.png", PNG, "image/png"),
            ("notes.txt", "Résumé de la note".encode(), "text/plain"),
            ("blob.bin", b"\x00\x01\x02", "application/octet-stream"),
        )
        data = build_pdf([item])
        text = pdf_text(data)
        assert "Attachments (3)" in text
        for name in ("pixel.png", "notes.txt", "blob.bin"):
            assert name in text
        assert "Résumé de la note" in text
        assert b"/Subtype /Image" in data or b"/Subtype/Image" in data

    @needs_pdftotext
    def test_long_text_attachment_is_cut(self):
        big = b"line\n" * (pdfexport.TEXT_PREVIEW_LIMIT // 5 + 100)
        text = pdf_text(build_pdf([self.attachments_entry(("big.txt", big, "text/plain"))]))
        assert "preview limited" in text

    @needs_pdftotext
    def test_broken_image_does_not_break_the_pdf(self):
        item = self.attachments_entry(("bad.png", b"not a png at all", "image/png"))
        assert "could not be decoded" in pdf_text(build_pdf([item]))

    def test_attachment_preview_of_an_unknown_type_is_empty(self):
        builder = pdfexport._Builder(PdfOptions(), pdfexport._load_fonts(), 400)
        assert (
            builder.attachment_preview(AttachmentData(0, "a.bin", "application/zip", b"PK")) == []
        )


class TestFonts:
    @pytest.fixture(autouse=True)
    def fresh_cache(self, monkeypatch):
        monkeypatch.setattr(pdfexport, "_fonts_cache", [])

    def test_vera_fallback_without_dejavu(self, monkeypatch):
        monkeypatch.setattr(pdfexport, "_FONT_DIRS", ())
        monkeypatch.delenv(pdfexport.FONT_DIR_ENV, raising=False)
        fonts = pdfexport._load_fonts()
        assert fonts.regular == "PM-Sans"
        assert fonts.mono == "Courier"
        assert pdfexport._clean("é日", fonts.regular, fonts) == "é?"
        assert pdfexport._clean("é日", fonts.mono, fonts) == "é?"
        assert pdfexport._clean("a\tb\r\nc", fonts.mono, fonts) == "a    b\nc"
        assert build_pdf([entry(quality=False)]).startswith(b"%PDF")

    def test_core_fonts_as_a_last_resort(self, monkeypatch):
        monkeypatch.setattr(pdfexport, "_FONT_DIRS", ())

        def broken(*_args, **_kwargs):
            raise OSError("no font")

        monkeypatch.setattr(pdfexport, "_register", broken)
        fonts = pdfexport._load_fonts()
        assert fonts.regular == "Helvetica"
        assert pdfexport._clean("é日", fonts.regular, fonts) == "é?"
        assert build_pdf([entry(quality=False)]).startswith(b"%PDF")

    def test_font_directory_from_the_environment(self, monkeypatch, tmp_path):
        monkeypatch.setenv(pdfexport.FONT_DIR_ENV, str(tmp_path))
        # An empty directory is skipped: the usual fonts are found anyway.
        assert pdfexport._load_fonts().regular in ("PM-Sans", "Helvetica")

    def test_dejavu_without_oblique(self, monkeypatch, tmp_path):
        source = pdfexport._find(
            [pdfexport.Path(p) for p in pdfexport._FONT_DIRS], ("DejaVuSans.ttf",)
        )
        if source is None:
            pytest.skip("DejaVu is not installed")
        for name in ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSansMono.ttf"):
            shutil.copy(source.parent / name, tmp_path / name)
        monkeypatch.setattr(pdfexport, "_FONT_DIRS", ())
        monkeypatch.setenv(pdfexport.FONT_DIR_ENV, str(tmp_path))
        fonts = pdfexport._load_fonts()
        assert fonts.italic == "PM-Sans"
        assert fonts.mono_bold == "PM-Mono"
        assert pdfexport._clean("Привет", fonts.regular, fonts) == "Привет"


class TestWrapping:
    def test_hard_and_word_wrap(self):
        fonts = pdfexport._load_fonts()
        text = "aaaa bbbb cccc dddd eeee ffff gggg hhhh " * 3
        width = pdfexport.pdfmetrics.stringWidth("M", fonts.mono, 8) * 30
        hard = pdfexport._wrap_lines(text, fonts.mono, 8, width)
        soft = pdfexport._wrap_lines(text, fonts.mono, 8, width, words=True)
        assert all(len(line) <= 30 for line in hard.split("\n"))
        assert all(len(line) <= 30 for line in soft.split("\n"))
        assert max(len(line) for line in hard.split("\n")) == 30
        assert not any(line.startswith("b") and len(line) < 5 for line in soft.split("\n"))

    def test_blank_lines_survive(self):
        fonts = pdfexport._load_fonts()
        assert pdfexport._wrap_lines("a\n\nb", fonts.mono, 8, 500, words=True) == "a\n\nb"


# --------------------------------------------------------------------------- REST API


@pytest.fixture
def http(server):
    return server.web.app.test_client()


@pytest.fixture
def stored(server, smtp):
    """Three messages in the box ``alice``; returns their ids."""
    smtp.ehlo()
    ids = []
    for i in range(3):
        msg = make(
            html=HTML,
            headers={"Subject": f"Order {i}", "To": "alice@example.net"},
            attachments=[("pixel.png", PNG, "image/png")] if i == 0 else None,
        )
        smtp.mail(f"bounce@{DOMAIN}")
        smtp.rcpt("alice@example.net")
        code, _ = smtp.data(to_bytes(msg))
        assert code == 250
        ids.append(i + 1)
    return ids


class TestApi:
    def test_one_message(self, http, stored):
        response = http.get("/api/boxes/alice/id/2/pdf")
        assert response.status_code == 200
        assert response.mimetype == "application/pdf"
        assert response.data.startswith(b"%PDF")
        disposition = response.headers["Content-Disposition"]
        assert disposition.startswith("attachment")
        assert "alice-2-Order-1.pdf" in disposition

    def test_short_form_of_the_route(self, http, stored):
        assert http.get("/api/alice/id/2/pdf").status_code == 200

    def test_unknown_message(self, http, stored):
        response = http.get("/api/boxes/alice/id/99/pdf")
        assert response.status_code == 404

    def test_selection_in_the_requested_order(self, http, stored):
        response = http.get("/api/boxes/alice/pdf?ids=3,1")
        assert response.status_code == 200
        assert "alice-2-messages.pdf" in response.headers["Content-Disposition"]
        if shutil.which("pdftotext"):
            text = pdf_text(response.data)
            assert text.index("Order 2") < text.index("Order 0")
            assert "Order 1" not in text

    def test_ids_can_be_repeated_and_duplicated(self, http, stored):
        response = http.get("/api/boxes/alice/pdf?id=1&id=2,2&ids=3")
        assert response.status_code == 200
        assert "alice-3-messages.pdf" in response.headers["Content-Disposition"]

    def test_whole_box_without_ids(self, http, stored):
        response = http.get("/api/boxes/alice/pdf")
        assert response.status_code == 200
        assert "alice-3-messages.pdf" in response.headers["Content-Disposition"]

    def test_filters_of_the_list_apply_without_ids(self, http, stored):
        response = http.get("/api/boxes/alice/pdf?subject=Order 2")
        assert response.status_code == 200
        assert "alice-3-Order-2.pdf" in response.headers["Content-Disposition"]
        assert http.get("/api/boxes/alice/pdf?q=nothing-matches").status_code == 404
        assert http.get("/api/boxes/alice/pdf?order=sideways").status_code == 400

    def test_missing_ids(self, http, stored):
        response = http.get("/api/boxes/alice/pdf?ids=1,98,99")
        assert response.status_code == 404
        assert "98, 99" in response.get_json()["error"]

    def test_message_of_another_box_is_not_found(self, http, stored):
        assert http.get("/api/boxes/bob/pdf?ids=1").status_code == 404

    @pytest.mark.parametrize(
        "query",
        [
            "ids=1,abc",
            "ids=1&sections=text,nope",
            "ids=1&raw_limit=abc",
            "ids=1&raw_limit=-5",
            "ids=1&type=weird",
            "ids=1&min_severity=weird",
        ],
    )
    def test_bad_parameters(self, http, stored, query):
        response = http.get(f"/api/boxes/alice/pdf?{query}")
        assert response.status_code == 400
        assert response.get_json()["error"]

    def test_inline_and_title(self, http, stored):
        response = http.get("/api/boxes/alice/pdf?ids=1,2&inline=1&title=Release%20check")
        assert response.headers["Content-Disposition"].startswith("inline")
        if shutil.which("pdftotext"):
            assert "Release check" in pdf_text(response.data)

    def test_sections_and_quality_options(self, http, stored):
        small = http.get("/api/boxes/alice/pdf?ids=1&sections=text").data
        full = http.get("/api/boxes/alice/pdf?ids=1").data
        gmail = http.get("/api/boxes/alice/pdf?ids=1&provider=gmail&type=bulk").data
        assert len(small) < len(full)
        assert gmail != full
        if shutil.which("pdftotext"):
            text = pdf_text(gmail)
            assert "Gmail / Google Workspace" in text
            assert "Yahoo Mail / AOL" not in text

    def test_quality_follows_the_user_settings(self, http, stored):
        http.put(
            "/api/users/alice",
            json={"quality": {"providers": ["yahoo"], "disabled_checks": ["content.*"]}},
        )
        data = http.get("/api/boxes/alice/pdf?ids=1").data
        if shutil.which("pdftotext"):
            text = pdf_text(data)
            assert "Yahoo Mail / AOL" in text
            assert "Gmail / Google Workspace" not in text

    def test_rejected_records_are_exported_without_content(self, http, server, stored):
        server.storage.add_rejection(
            sender="s@x.org", box="alice", rcpt_to="n@x", code=550, reply="nope"
        )
        response = http.get("/api/boxes/alice/pdf?kind=rejected")
        assert response.status_code == 200
        if shutil.which("pdftotext"):
            assert "550 nope" in pdf_text(response.data)

    def test_too_many_messages(self, http, stored, monkeypatch):
        monkeypatch.setattr(web, "MAX_PDF_MESSAGES", 2)
        response = http.get("/api/boxes/alice/pdf")
        assert response.status_code == 400
        assert "too many" in response.get_json()["error"]
        assert http.get("/api/boxes/alice/pdf?ids=1,2").status_code == 200

    def test_not_installed(self, http, stored, monkeypatch):
        monkeypatch.setattr(pdfexport, "_HAS_REPORTLAB", False)
        for path in ("/api/boxes/alice/id/1/pdf", "/api/boxes/alice/pdf?ids=1"):
            response = http.get(path)
            assert response.status_code == 501
            assert "poubelmail[pdf]" in response.get_json()["error"]

    def test_a_subject_can_still_be_found_by_its_name(self, http, stored):
        assert http.get("/api/boxes/alice/Order 1").get_json()["subject"] == "Order 1"

    def test_the_list_view_is_unchanged(self, http, stored):
        data = http.get("/api/alice?order=asc&limit=2").get_json()
        assert [m["subject"] for m in data["messages"]] == ["Order 0", "Order 1"]


class TestClient:
    @pytest.fixture
    def client(self, server):
        return PoubelmailClient(f"http://127.0.0.1:{server.config.web_port}")

    def test_one_id_several_ids_and_messages(self, client, stored):
        assert client.get_pdf("alice", 1).startswith(b"%PDF")
        assert client.get_pdf("alice", [3, 1]).startswith(b"%PDF")
        messages = client.list_messages("alice")
        data = client.get_pdf("alice", messages[:2], sections=["text", "raw"], raw_limit=500)
        assert data.startswith(b"%PDF")
        assert client.get_pdf("alice", messages[0]).startswith(b"%PDF")

    def test_whole_mailbox_and_options(self, client, stored):
        data = client.get_pdf(
            "alice", title="All", sections="headers", provider="gmail", mail_type="bulk", dns=False
        )
        assert data.startswith(b"%PDF")

    def test_errors(self, client, stored):
        with pytest.raises(PoubelmailError, match="not found"):
            client.get_pdf("alice", 99)
        with pytest.raises(PoubelmailError, match="unknown PDF section"):
            client.get_pdf("alice", 1, sections="nope")


class TestEdges:
    def test_dates(self):
        assert pdfexport._fmt_date(None) == ""
        assert pdfexport._fmt_date("not a date") == "not a date"
        assert pdfexport._fmt_date("2026-12-08T12:10:00+00:00").startswith("2026-12-08 12:10:00")

    def test_text_is_untouched_for_a_font_without_glyph_table(self):
        fonts = pdfexport._load_fonts()
        assert pdfexport._clean("é日", "Unknown-Font", fonts) == "é日"

    def test_findings_without_location_detail_or_docs(self):
        item = entry()
        assert item.quality is not None
        for card in [item.quality, *item.quality["providers"].values()]:
            for finding in card["findings"]:
                finding["location"] = ""
                finding["detail"] = ""
                finding["recommendation"] = ""
            card["guidelines"] = ["A guideline"]
            card["docs_url"] = ""
        assert build_pdf([item]).startswith(b"%PDF")

    def test_font_directory_without_mono_or_with_broken_files(self, monkeypatch, tmp_path):
        monkeypatch.setattr(pdfexport, "_fonts_cache", [])
        monkeypatch.setattr(pdfexport, "_FONT_DIRS", ())
        monkeypatch.setenv(pdfexport.FONT_DIR_ENV, str(tmp_path))
        (tmp_path / "DejaVuSans.ttf").write_bytes(b"broken")
        assert pdfexport._load_fonts().regular == "PM-Sans"  # no mono: the Vera fallback
        monkeypatch.setattr(pdfexport, "_fonts_cache", [])
        (tmp_path / "DejaVuSansMono.ttf").write_bytes(b"broken")
        assert pdfexport._load_fonts().regular == "PM-Sans"  # broken files: the Vera fallback

    def test_empty_ids_in_the_list_are_ignored(self, http, stored):
        assert http.get("/api/boxes/alice/pdf?ids=1,,2,").status_code == 200


class TestWithoutOptionalDependencies:
    """The base install (no extras) must import and run: reportlab and the like are optional."""

    SCRIPT = """
import importlib, pkgutil, sys

BLOCKED = ("reportlab", "spellchecker", "dns", "dkim", "nacl", "cryptography", "authres")


class Block:
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in BLOCKED:
            raise ImportError("blocked " + name)


sys.meta_path.insert(0, Block())
import poubelmail, poubelmail_client

for package in (poubelmail, poubelmail_client):
    for module in pkgutil.walk_packages(package.__path__, package.__name__ + "."):
        if not module.name.endswith("pytest_plugin"):
            importlib.import_module(module.name)

from poubelmail import pdfexport
from poubelmail.quality import analyze

assert not pdfexport.available()
try:
    pdfexport.build_pdf([])
except pdfexport.PdfUnavailableError:
    pass
else:
    raise SystemExit("build_pdf must refuse without reportlab")
raw = b"From: a@example.com\\r\\nSubject: x\\r\\n\\r\\nHello\\r\\n"
report = analyze(raw, mail_from="a@example.com")
print("ok", report.checks_run)
"""

    def test_imports_and_analysis_work_without_extras(self):
        import subprocess
        import sys

        result = subprocess.run(
            [sys.executable, "-c", self.SCRIPT], capture_output=True, text=True, timeout=120
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.startswith("ok")
