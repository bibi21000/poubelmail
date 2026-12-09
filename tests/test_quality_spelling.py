"""Language detection and spell check of the quality analysis."""

from __future__ import annotations

import builtins
import sys

import pytest
from click.testing import CliRunner

from poubelmail.cli import cli
from poubelmail.quality import QualitySettings, spelling
from quality_helpers import codes, make, run, to_bytes

pytest.importorskip("spellchecker")

FR = (
    "Bonjour,\n\nVotre commande a été expédiée aujourd'hui. Vous pouvez suivre le colis depuis "
    "l'espace client. Merci de votre confiance, c'est un plaisir.\n\nCordialement,\nL'équipe"
)
EN = (
    "Hello,\n\nYour order has been shipped today. You can follow the parcel from your account "
    "page. Thanks for your trust, we hope you will enjoy it.\n\nRegards, the team"
)
DE = (
    "Hallo,\n\nIhre Bestellung wurde heute versendet. Sie können die Paketverfolgung auf der "
    "Seite Ihres Kontos nutzen. Vielen Dank für Ihr Vertrauen.\n\nFreundliche Grüße"
)
ES = (
    "Hola,\n\nSu pedido ha sido enviado hoy. Puede seguir el paquete desde su cuenta. "
    "Gracias por su confianza, estamos muy contentos con usted.\n\nUn saludo"
)


@pytest.fixture(autouse=True)
def default_languages():
    spelling.configure("fr,en,de")
    yield
    spelling.configure(None)


def spell(body, headers=None, **kwargs):
    headers = dict(headers or {})
    # set_content() drops the Content-* headers: they are added afterwards
    late = {k: headers.pop(k) for k in list(headers) if k.startswith("Content-")}
    msg = make(body=body, headers=headers, **kwargs)
    for name, value in late.items():
        msg[name] = value
    settings = QualitySettings(disabled_checks=["auth.*", "dns.*", "headers.*"])
    return run(to_bytes(msg), settings=settings)


def finding(report, code):
    return next((f for f in report.overall.findings if f.code == code), None)


class TestDetection:
    @pytest.mark.parametrize(("text", "lang"), [(FR, "fr"), (EN, "en"), (DE, "de"), (ES, "es")])
    def test_languages(self, text, lang):
        detection = spelling.detect_language(text)
        assert detection.language == lang
        assert detection.confident

    def test_too_short_or_unrecognisable(self):
        assert spelling.detect_language("Hi there").language is None
        assert spelling.detect_language("").language is None
        assert not spelling.detect_language("zzz qqq xxx yyy www vvv uuu ttt sss").confident

    def test_language_tags(self):
        assert spelling.normalise_language("fr-FR") == "fr"
        assert spelling.normalise_language("DE_at") == "de"
        assert spelling.normalise_language("en, fr") == "en"
        assert spelling.normalise_language("") is None
        assert spelling.normalise_language("*") is None

    def test_parse_languages(self):
        assert spelling.parse_languages("fr, EN;de  fr") == ("fr", "en", "de")
        assert spelling.parse_languages(["it"]) == ("it",)


class TestWords:
    @pytest.mark.parametrize(
        ("lang", "word"),
        [
            ("fr", "commande"),
            ("fr", "aujourd'hui"),
            ("fr", "qu'il"),
            ("fr", "c'est"),
            ("fr", "peut-être"),
            ("fr", "l" + spelling.APOSTROPHE + "équipe"),
            ("en", "shipped"),
            ("de", "Paketverfolgung"),
            ("de", "Bestellungsbestätigung"),
        ],
    )
    def test_correct_words(self, lang, word):
        assert spelling.is_correct(lang, word)

    @pytest.mark.parametrize(
        ("lang", "word"), [("fr", "commmande"), ("en", "shiped"), ("de", "bestelung")]
    )
    def test_misspelled_words(self, lang, word):
        assert not spelling.is_correct(lang, word)

    def test_english_loanwords_are_tolerated_in_other_languages(self):
        assert spelling.is_correct("fr", "newsletter", ("en",))
        assert spelling.is_correct("fr", "l'email", ("en",))
        assert not spelling.is_correct("fr", "newsletter")

    def test_candidates_skip_names_codes_and_acronyms(self):
        text = "Hello McDonald's iPhone NASA A12b 3rd www.exemple.io me@x.org and Bob. Fine"
        assert list(spelling.candidate_words(text)) == ["Hello", "Fine"]
        assert list(spelling.candidate_words("ok. Bonjour tout", frozenset({"ok"}))) == [
            "Bonjour",
            "tout",
        ]

    def test_suggestions(self):
        assert spelling.suggest("fr", "commmande") == "commande"
        assert spelling.suggest("en", "qwertyuiop") is None

    def test_check_text_counts(self):
        checked, wrong = spelling.check_text("Your acount, your acount and shiped", "en")
        assert checked == 5
        assert wrong["acount"].count == 2
        assert set(wrong) == {"acount", "shiped"}


class TestCheck:
    @pytest.mark.parametrize("body", [FR, EN, DE])
    def test_correct_text_has_no_finding(self, body):
        found = codes(spell(body))
        assert not [c for c in found if c.startswith("content.spelling")]

    def test_french_mistake_is_found_and_suggested(self):
        f = finding(spell(FR.replace("commande", "commmande")), "content.spelling.errors")
        assert f.severity.label == "minor"
        assert "commmande -> commande" in f.detail
        assert "(fr)" in f.title

    def test_english_mistake(self):
        f = finding(spell(EN.replace("shipped", "shiped")), "content.spelling.errors")
        assert f is not None
        assert "shiped" in f.detail

    def test_many_mistakes_are_major(self):
        body = EN.replace("shipped", "shiped").replace("follow", "folow").replace("order", "ordr")
        body = body.replace("parcel", "parcell").replace("trust", "trsut").replace("page", "paage")
        f = finding(spell(body), "content.spelling.errors")
        assert f.severity.label == "major"

    def test_a_subject_typo_is_major(self):
        report = spell(EN, headers={"Subject": "Your ordr has shipped"})
        f = finding(report, "content.spelling.subject")
        assert f.severity.label == "major"
        assert f.location == "Subject"

    def test_language_not_in_the_configured_list(self):
        found = codes(spell(ES))
        assert "content.spelling.language_unsupported" in found
        assert "content.spelling.errors" not in found
        spelling.configure("es")
        spanish = spell(ES, headers={"Subject": "Su pedido ha sido enviado"})
        assert "content.spelling.language_unsupported" not in codes(spanish)

    def test_only_the_configured_languages_are_checked(self):
        spelling.configure("en")
        found = codes(spell(DE.replace("Bestellung", "Bestelung")))
        assert "content.spelling.language_unsupported" in found

    def test_unknown_language(self):
        body = "zzzz qqqq xxxx yyyy wwww vvvv uuuu tttt ssss rrrr"
        assert "content.spelling.language_unknown" in codes(spell(body))

    def test_names_and_domains_are_not_mistakes(self):
        body = EN + "\n\nSent by Zorblax from zorblaxshop.io with the zorblax app."
        found = spell(body, headers={"From": "Zorblax Shop <hi@zorblaxshop.io>"})
        assert "content.spelling.errors" not in codes(found)

    def test_each_paragraph_has_its_own_language(self):
        body = EN + "\n\n" + FR.replace("commande", "commmande")
        f = finding(spell(body), "content.spelling.errors")
        assert "commmande" in f.detail
        assert "(fr)" in f.title

    def test_html_message_is_checked(self):
        html = f"<html lang='en'><body><p>{EN.replace('shipped', 'shiped')}</p></body></html>"
        raw = to_bytes(make(html=html, body=""))
        report = run(raw, settings=QualitySettings(disabled_checks=["auth.*", "dns.*"]))
        assert "content.spelling.errors" in codes(report)

    def test_the_check_can_be_disabled(self):
        settings = QualitySettings(disabled_checks=["content.spelling"])
        report = run(to_bytes(make(body=EN.replace("shipped", "shiped"))), settings=settings)
        assert "content.spelling.errors" not in codes(report)


class TestLanguageCheck:
    def test_declared_language_mismatch(self):
        report = spell(EN, headers={"Content-Language": "fr-FR"})
        f = finding(report, "content.language.mismatch")
        assert f.severity.label == "minor"
        assert "fr" in f.title
        assert "en" in f.title

    def test_html_lang_mismatch(self):
        html = f"<html lang='de'><body><p>{EN}</p></body></html>"
        report = run(to_bytes(make(html=html, body="")))
        assert "content.language.mismatch" in codes(report)

    def test_matching_or_missing_declaration_is_fine(self):
        assert "content.language.mismatch" not in codes(
            spell(EN, headers={"Content-Language": "en"})
        )
        assert "content.language.mismatch" not in codes(spell(EN))

    def test_declared_language_is_the_fallback_for_short_texts(self):
        short = "Salut, voici votre commmande"
        report = spell(short, headers={"Content-Language": "fr"})
        assert "content.spelling.errors" in codes(report)


class TestConfiguration:
    def test_configure_validates_the_dictionaries(self):
        assert spelling.configure(["it", "nl"]) == ("it", "nl")
        with pytest.raises(ValueError, match="no spelling dictionary for: xx"):
            spelling.configure("fr,xx")

    def test_environment_and_default(self, monkeypatch):
        monkeypatch.setenv(spelling.ENV_LANGUAGES, "es it")
        assert spelling.configure(None) == ("es", "it")
        monkeypatch.delenv(spelling.ENV_LANGUAGES)
        assert spelling.configure(None) == spelling.DEFAULT_LANGUAGES == ("fr", "en", "de")

    def test_languages_before_any_configuration(self, monkeypatch):
        monkeypatch.setattr(spelling, "_configured", None)
        monkeypatch.setenv(spelling.ENV_LANGUAGES, "pt")
        assert spelling.languages() == ("pt",)
        monkeypatch.delenv(spelling.ENV_LANGUAGES)
        assert spelling.languages() == ("fr", "en", "de")

    def test_installed_languages(self):
        assert {"fr", "en", "de"} <= set(spelling.installed_languages())

    def test_cli_option(self):
        result = CliRunner().invoke(cli, ["--help"])
        assert "--spell-languages" in result.output
        assert "POUBELMAIL_SPELL_LANGUAGES" in result.output
        assert "SPELL_LANGUAGES" in result.output

    def test_server_fails_early_on_an_unknown_language(self, tmp_path):
        from poubelmail.cli import Server
        from poubelmail.config import ServerConfig

        config = ServerConfig(db_path=str(tmp_path / "x.db"), spell_languages=("xx",))
        with pytest.raises(ValueError, match="no spelling dictionary"):
            Server(config)

    def test_plugins_endpoint_reports_the_spell_check(self, server):
        data = server.web.app.test_client().get("/api/quality/plugins").get_json()
        assert data["spelling"]["available"] is True
        assert data["spelling"]["languages"] == ["fr", "en", "de"]
        assert "fr" in data["spelling"]["installed"]
        ids = {c["id"] for c in data["checks"]}
        assert {"content.spelling", "content.language"} <= ids


class TestWithoutTheLibrary:
    @pytest.fixture
    def no_spellchecker(self, monkeypatch):
        monkeypatch.delitem(sys.modules, "spellchecker", raising=False)
        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "spellchecker":
                raise ImportError("no spellchecker")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", fake_import)

    def test_info_finding_only(self, no_spellchecker):
        assert not spelling.available()
        assert spelling.installed_languages() == []
        f = finding(spell(EN), "content.spelling.unavailable")
        assert f.severity.label == "info"
        assert "poubelmail[spelling]" in f.recommendation

    def test_configure_accepts_any_language(self, no_spellchecker):
        assert spelling.configure("xx") == ("xx",)


class TestPrune:
    @pytest.fixture
    def folder(self, tmp_path, monkeypatch):
        for lang in ("fr", "en", "de", "es"):
            (tmp_path / f"{lang}.json.gz").write_bytes(b"x")
        (tmp_path / "other.txt").write_text("keep me")
        monkeypatch.setattr(spelling, "resources_dir", lambda: str(tmp_path))
        return tmp_path

    def test_keeps_only_the_wanted_languages(self, folder):
        assert spelling.prune_dictionaries("fr, en,de") == ["es"]
        assert sorted(p.name for p in folder.iterdir()) == [
            "de.json.gz",
            "en.json.gz",
            "fr.json.gz",
            "other.txt",
        ]
        assert spelling.prune_dictionaries(["fr"]) == ["de", "en"]

    def test_missing_dictionary_deletes_nothing(self, folder):
        with pytest.raises(ValueError, match="no spelling dictionary for: xx"):
            spelling.prune_dictionaries("fr,xx")
        assert len(list(folder.glob("*.json.gz"))) == 4

    def test_not_installed(self, monkeypatch):
        monkeypatch.setattr(spelling, "resources_dir", lambda: None)
        with pytest.raises(ValueError, match="not installed"):
            spelling.prune_dictionaries("fr")

    def test_command_line(self, folder, capsys):
        assert spelling.main(["fr,en"]) == 0
        assert "kept: fr, en; removed: de, es" in capsys.readouterr().out
        assert spelling.main(["fr,xx"]) == 1
        assert "error:" in capsys.readouterr().out
        assert spelling.main([]) == 2
        assert "usage" in capsys.readouterr().out
        assert spelling.main(["fr,en"]) == 0
        assert "removed: none" in capsys.readouterr().out


def test_cli_refuses_an_unknown_language(tmp_path):
    result = CliRunner().invoke(cli, ["--spell-languages", "fr,xx", "--db", str(tmp_path / "x.db")])
    assert result.exit_code == 2
    assert "--spell-languages: no spelling dictionary for: xx" in result.output
