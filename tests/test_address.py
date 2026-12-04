"""Strict syntax checks of the SMTP command arguments (no server needed)."""

from __future__ import annotations

import pytest

from poubelmail.address import (
    AddressSyntaxError,
    ParameterSyntaxError,
    SyntaxProblem,
    check_domain,
    check_helo_argument,
    check_local_part,
    check_mail_from,
    check_path,
    check_rcpt_to,
)

LABEL63 = "x" * 63

VALID_RCPT = [
    "<alice@example.org>",
    "<Alice.Smith+tag@sub.example.com>",
    "<a@localhost>",
    "<a@x-y.org>",
    "<a@1.org>",
    "<a@[1.2.3.4]>",
    "<a@[IPv6:::1]>",
    "<a@[IPv6:2001:db8::1]>",
    '<"quoted local"@x.org>',
    '<"a\\"b"@x.org>',
    '<"a@b"@x.org>',
    "<!#$%&'*+-/=?^_`{|}~@x.org>",
    "<postmaster>",
    "<Postmaster>",
    "<@r1.org,@r2.org:a@x.org>",
    "<a@x.org> NOTIFY=NEVER",
    "<a@x.org> ORCPT=rfc822;a@x.org",
    "<" + "a" * 64 + "@x.org>",
    f"<a@{LABEL63}.org>",
    "<a@" + ".".join(["x" * 60] * 3) + ">",
]

INVALID_RCPT = [
    ("alice@x.org", "angle brackets"),
    ("<alice@x.org", "not closed"),
    ("alice@x.org>", "angle brackets"),
    ("<>", "empty"),
    ("<alice>", "no '@'"),
    ("<not an address>", "no '@'"),
    ("<alice@>", "domain is empty"),
    ("<@x.org>", "source route"),
    ("<a b@x.org>", "local part"),
    ("<a@b@x.org>", "domain"),
    ("<a..b@x.org>", "empty element"),
    ("<.a@x.org>", "empty element"),
    ("<a.@x.org>", "empty element"),
    ("<a,b@x.org>", "local part"),
    ("<a;b@x.org>", "local part"),
    ("<a(b)@x.org>", "local part"),
    ("<a\x00b@x.org>", "local part"),
    ("< a@x.org >", "local part"),
    ('<"unterminated@x.org>', "not closed"),
    ('<"a"b@x.org>', "after the quoted"),
    ('<"a"x.org>', "missing '@'"),
    ("<a@x..org>", "empty label"),
    ("<a@.x.org>", "empty label"),
    ("<a@x.org.>", "empty label"),
    ("<a@-x.org>", "start or end"),
    ("<a@x-.org>", "start or end"),
    ("<a@x_y.org>", "'_'"),
    ("<a@exa mple.org>", "domain"),
    ("<a@[bad]>", "address literal"),
    ("<a@[1.2.3.256]>", "address literal"),
    ("<a@[1.2.3.4>", "not closed"),
    ("<a@[IPv6:zzz]>", "address literal"),
    ("<" + "a" * 65 + "@x.org>", "longer than 64"),
    (f"<a@{'x' * 64}.org>", "longer than 63"),
    ("<a@" + ".".join(["x" * 60] * 5) + ">", "longer than 256"),
    ("<a<b>@x.org>", "unexpected text"),
    ("<a@x.org>,<b@x.org>", "unexpected text"),
    ("<a@x.org><b@y.org>", "unexpected text"),
    ("<é@x.org>", "SMTPUTF8"),
    ("<a@é.org>", "SMTPUTF8"),
]


@pytest.mark.parametrize("argument", VALID_RCPT)
def test_valid_recipients(argument):
    check_rcpt_to(argument)


@pytest.mark.parametrize(("argument", "reason"), INVALID_RCPT)
def test_invalid_recipients(argument, reason):
    with pytest.raises(AddressSyntaxError, match=reason):
        check_rcpt_to(argument)


class TestMailFrom:
    @pytest.mark.parametrize("argument", ["<>", "<a@b.org>", "<a@b.org> SIZE=100", "<> SIZE=1"])
    def test_valid(self, argument):
        check_mail_from(argument)

    @pytest.mark.parametrize(
        "argument", ["a@b.org", "<a@>", "<alice>", "<postmaster>", "<a b@c.org>", "<a@b.org"]
    )
    def test_invalid_sender(self, argument):
        with pytest.raises(AddressSyntaxError):
            check_mail_from(argument)

    def test_postmaster_is_not_a_valid_sender(self):
        with pytest.raises(AddressSyntaxError, match="no '@'"):
            check_mail_from("<postmaster>")


class TestParameters:
    @pytest.mark.parametrize(
        ("argument", "reason"),
        [
            ("<a@b.org> BODY=8BITMIME BODY=7BIT", "duplicate parameter BODY"),
            ("<a@b.org> body=8bitmime BODY=7BIT", "duplicate parameter BODY"),
            ("<a@b.org>  SIZE=1", "single space"),
            ("<a@b.org> SIZE=1 ", "single space"),
            ("<a@b.org> =1", "invalid parameter"),
            ("<a@b.org> SI_ZE=1", "invalid parameter"),
            ("<a@b.org> SIZE=", "invalid parameter"),
        ],
    )
    def test_invalid_parameters(self, argument, reason):
        with pytest.raises(ParameterSyntaxError, match=reason):
            check_mail_from(argument)

    def test_text_glued_to_the_address_is_an_address_error(self):
        with pytest.raises(AddressSyntaxError, match="unexpected text"):
            check_mail_from("<a@b.org>SIZE=1")


class TestInternationalizedAddresses:
    def test_non_ascii_is_valid_with_smtputf8(self):
        check_rcpt_to("<é@x.org>", smtputf8=True)
        check_rcpt_to("<a@é.org>", smtputf8=True)
        check_rcpt_to('<"é x"@x.org>', smtputf8=True)
        check_mail_from("<é@é.org> SMTPUTF8")

    def test_non_ascii_is_refused_without_smtputf8(self):
        with pytest.raises(AddressSyntaxError, match="SMTPUTF8"):
            check_mail_from("<é@x.org>")

    def test_symbols_are_still_invalid_in_a_domain(self):
        with pytest.raises(AddressSyntaxError, match="domain"):
            check_rcpt_to("<a@é!.org>", smtputf8=True)


class TestHelo:
    @pytest.mark.parametrize(
        "name", ["localhost", "mail.example.org", "my_host", "[127.0.0.1]", "[IPv6:::1]", "!!!"]
    )
    def test_valid(self, name):
        check_helo_argument(name)

    @pytest.mark.parametrize("name", ["bad host name", "a\tb", "", "[bad]", "[1.2.3.4"])
    def test_invalid(self, name):
        with pytest.raises(SyntaxProblem):
            check_helo_argument(name)


class TestDirectChecks:
    """Branches of the low-level checkers that ``check_path`` shields from."""

    def test_domain_longer_than_the_limit(self):
        # 4 labels of 63 octets + 3 dots = 255 (ok); one more octet crosses the limit.
        check_domain(".".join(["x" * 63] * 4)[:255])
        with pytest.raises(AddressSyntaxError, match="longer than 255"):
            check_domain(".".join(["x" * 63] * 4) + ".y")

    def test_non_alphanumeric_non_ascii_domain_character(self):
        with pytest.raises(AddressSyntaxError, match="invalid character"):
            check_domain("é€.org", smtputf8=True)

    def test_empty_local_part(self):
        with pytest.raises(AddressSyntaxError, match="local part is empty"):
            check_local_part("")

    @pytest.mark.parametrize(
        ("local", "reason"),
        [
            ('"abc\\', "invalid escape"),
            ('"a\\\x01"', "invalid escape"),
            ('"a"b', "unexpected text"),
            ('"a\x01b"', "invalid character"),
            ('"abc', "not closed"),
        ],
    )
    def test_invalid_quoted_local_parts(self, local, reason):
        with pytest.raises(AddressSyntaxError, match=reason):
            check_local_part(local)

    def test_quoted_local_part_without_closing_quote_in_a_path(self):
        with pytest.raises(AddressSyntaxError, match="not closed"):
            check_path('"abc\\')
