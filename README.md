<p align="center"><img src="docs/logo.png" alt="poubelmail logo" width="160"></p>

[![CircleCI](https://dl.circleci.com/status-badge/img/gh/bibi21000/poubelmail/tree/main.svg?style=shield)](https://dl.circleci.com/status-badge/redirect/gh/bibi21000/poubelmail/tree/main)
[![codecov](https://codecov.io/gh/bibi21000/poubelmail/graph/badge.svg?token=4124GIOJAK)](https://codecov.io/gh/bibi21000/poubelmail)
![PyPI - Downloads](https://img.shields.io/pypi/dm/poubelmail)

# poubelmail

A tiny, local **Mailinator-like** mail server for testing the emails your applications send.

Point your application at `localhost:9025`: every message is accepted and stored in the mailbox named
after the recipient (`alice@anything.com` → mailbox `alice`). Read the messages in a web UI, through a
REST API, or from your tests with the bundled client library and pytest fixtures.

poubelmail is a development tool. It has no access control on its web UI and API: use it on
your own machine or on a trusted network.

## Features

- **Faithful SMTP** (built on [aiosmtpd](https://aiosmtpd.readthedocs.io/)): ESMTP, `SIZE`, `8BITMIME`,
  `SMTPUTF8`, `AUTH PLAIN/LOGIN` (on its own port), optional `STARTTLS`, null sender `MAIL FROM:<>`, `RSET`, `NOOP`, `VRFY`,
  RFC 5321 reply codes, `Return-Path` and `Received` headers added at delivery.
- **Strict address syntax**: invalid addresses are refused with `501` and the reason, like a real server does
  (see [Invalid addresses](#invalid-addresses)).
- **Several recipients**: each mailbox gets one copy; a rejected recipient does not prevent the others from
  receiving the message.
- **Failure simulation** with special mailboxes (see below): unknown user, full mailbox, any SMTP error code,
  dropped connection, refused message, and two extra ports for a refused connection and a refused `EHLO`.
- **Rejected envelopes are kept** in the sender's mailbox, so a test can check what the server refused.
- **Retention**: messages are deleted after 30 days (default) and the total is capped at 200 (default).
  Storage is a SQLite database.
- **Per-user size limit** (100 KiB by default), created through the API.
- **SMTP authentication on a dedicated port** (SMTP port + 1, `9026` by default): the main port never asks for a
  login. Credentials are managed through the API or `--auth` (see [docs/smtp.md](docs/smtp.md)).
- **Quality analysis** of every message: deliverability score out of 100, findings and recommendations per provider
  (Gmail, iCloud, Outlook, Yahoo...), optional DNS checks (SPF, DMARC, DKIM, MX, PTR, ARC), spell check in several
  languages and custom checks through plugins (see [docs/quality.md](docs/quality.md)).
- **PDF export** of one or several messages, with the quality report (see [docs/pdf.md](docs/pdf.md)).
- **Reply option**: a mailbox can email the PDF of each message back to its sender (see [docs/reply.md](docs/reply.md)).
- **Web UI** (port 9080): mailboxes, messages, HTML/text/headers/raw views, attachments, the management of
  the SMTP credentials ("SMTP auth" button) and the **server logs** ("Logs" button: SMTP connections and
  commands, stored and refused messages, filter by level and text, live view).
- **REST API**: list, search, `?since=` filter, headers, raw message, attachment download.
- **Python client** (standard library only) with `wait_for_messages()`, and **pytest fixtures**.

## Special mailboxes

The local part of the recipient address decides what happens (case-insensitive):

| Recipient starts with | SMTP reply to `RCPT TO` |
| --- | --- |
| `notexist` | `550 5.1.1` recipient address rejected: user unknown |
| `boxfull` | `552 5.2.2` mailbox full |
| `errorXXX` (`XXX` from 400 to 599) | the error `XXX`, e.g. `error451@x.org` → `451 4.0.0` |

Anything else (including `error`, `error99` or `error250`) is a regular mailbox.

### Connection and transaction failures

These simulations check how your application copes with each `smtplib` exception.

**By recipient**, on the normal SMTP port (matched on the prefix, ignoring case):

| Recipient starts with | What the server does | `smtplib` exception on the client |
| --- | --- | --- |
| `disconnect` | drops the connection at `RCPT TO`, without any reply | `SMTPServerDisconnected` |
| `dataerror` | accepts `RCPT TO`, then refuses the message after `DATA`: `554 5.6.0`, or the code that follows (`dataerror451` → `451`, 400 to 599) | `SMTPDataError` |

**By port**: the greeting and `EHLO` come before the client names any recipient, so a recipient cannot trigger
them. Two more listeners, always on the SMTP port **+ 2** and **+ 3** (`9027` and `9028` by default), do it for
every connection they receive (the port **+ 1**, `9026`, is the one that requires authentication):

| Port | What the server does | `smtplib` exception on the client |
| --- | --- | --- |
| SMTP port + 2 (`noconnect`) | replies `421 4.3.2` instead of the `220` greeting, and closes the connection | `SMTPConnectError` |
| SMTP port + 3 (`heloerror`) | accepts the connection, then refuses `EHLO` and `HELO` with `550 5.7.1` | `SMTPHeloError` |

```python
with pytest.raises(smtplib.SMTPConnectError):
    smtplib.SMTP("localhost", 9027)

with smtplib.SMTP("localhost", 9028) as smtp, pytest.raises(smtplib.SMTPHeloError):
    smtp.send_message(msg)          # sends EHLO, then HELO: both are refused
```

The `poubelmail_server` pytest fixture has `auth_port`, `noconnect_port` and `heloerror_port`. If one of these ports is already
used, the server still starts, the other listeners keep working, and a warning in the logs says which one is off.

Things to know:

- **`dataerror` refuses the whole message**, as SMTP has a single reply for the message: a valid recipient of the
  same message does not receive it either.
- **Where it is visible.** `disconnect` and `dataerror` are recorded in the **sender's** mailbox, like the other
  rejections (`kind: "rejected"`; `smtp_code` is `null` for `disconnect`, which has no reply). All the
  simulations write a `warning` that starts with `simulated` to the server logs. The two failure ports store
  nothing (there is no envelope yet). No bounce message is generated: a real server reports these failures
  synchronously to the client, which is what the exceptions above show.

## Invalid addresses

The addresses of `MAIL FROM` and `RCPT TO` are checked against the grammar of RFC 5321 (and RFC 6531 for
internationalized addresses). An invalid address is refused with a `501` that says what is wrong, for example:

```text
RCPT TO:<alice>          501 5.1.3 Bad recipient address syntax: the address has no '@' and no domain
RCPT TO:<a..b@x.org>     501 5.1.3 Bad recipient address syntax: the local part has an empty element ...
RCPT TO:alice@x.org      501 5.1.3 Bad recipient address syntax: the address must be enclosed in angle brackets
MAIL FROM:<a b@x.org>    501 5.1.7 Bad sender address syntax: invalid character ' ' in the local part ...
MAIL FROM:<a@b.org> BODY=7BIT BODY=8BITMIME
                         501 5.5.4 Syntax error in parameters: duplicate parameter BODY
EHLO bad host name       501 5.5.4 Syntax: EHLO hostname: the host name must be a single word without spaces
```

What is refused: a missing domain (only `<Postmaster>` may have none), a missing `@`, spaces and other special
characters outside a quoted string, empty elements (`a..b`, `.a`, `a.`), a local part over 64 characters, an invalid
domain (`-x.org`, `x_y.org`, empty or over-long labels), an invalid IP literal (`[1.2.3.256]`), a missing angle
bracket, text after the address, a duplicate ESMTP parameter, and non-ASCII characters unless the client sends
`SMTPUTF8`. A refused address is **not** stored anywhere (unlike the special mailboxes above, it is a syntax
error, not a delivery failure) but it is written to the logs as a warning.

Accepted on purpose, because real clients send them: a space after the colon (`MAIL FROM: <a@b.org>`), and any
single-word `EHLO` name (`my_container`, `localhost`, `[127.0.0.1]`).

The rejected envelope is stored in the **sender's** mailbox (the box of the `MAIL FROM` address, or
`mailer-daemon` for the null sender) with `kind: "rejected"`, the SMTP code and the reply text.

## Install

```console
pip install 'poubelmail[server]'      # server + client
pip install poubelmail                # client library and pytest plugin only
```

Optional extras, to add to `server` (`pip install 'poubelmail[server,pdf,quality-dns,spelling]'`):

| Extra | Brings | Needed for |
| --- | --- | --- |
| `quality-dns` | `dnspython` | DNS-based quality checks, direct delivery of the PDF replies |
| `spelling` | `pyspellchecker` | spell check of the quality analysis |
| `pdf` | `reportlab` | PDF export and the reply option |

Or use the Docker image: see [docs/docker.md](docs/docker.md).

## Quick start

```console
poubelmail                            # SMTP on 127.0.0.1:9025 (+ 9026 auth, 9027 and 9028 failures), web UI on http://127.0.0.1:9080
```

Send a mail from Python:

```python
import smtplib
from email.message import EmailMessage

msg = EmailMessage()
msg["From"], msg["To"], msg["Subject"] = "app@example.org", "alice@example.com", "Welcome"
msg.set_content("Hello Alice!")
with smtplib.SMTP("localhost", 9025) as smtp:
    smtp.send_message(msg)
```

Read it:

```console
curl -s localhost:9080/api/alice                 # list the messages of the mailbox "alice"
curl -s localhost:9080/api/alice/Welcome         # the message with its headers
```

or open <http://localhost:9080>.

## Options

Every option is also available as an environment variable (useful with Docker).

| Option | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `--host` | `POUBELMAIL_HOST` | `127.0.0.1` | Address to listen on |
| `--smtp-port` | `POUBELMAIL_SMTP_PORT` | `9025` | SMTP port |
| `--web-port` | `POUBELMAIL_WEB_PORT` | `9080` | Web UI and API port |
| `--db` | `POUBELMAIL_DB` | `poubelmail.db` | SQLite database path |
| `--retention-days` | `POUBELMAIL_RETENTION_DAYS` | `30` | Delete older messages and log entries (`0` = keep) |
| `--max-messages` | `POUBELMAIL_MAX_MESSAGES` | `200` | Maximum stored messages (`0` = unlimited) |
| `--max-size` | `POUBELMAIL_MAX_SIZE` | `100k` | Default maximum message size (`100k`, `1M`, bytes) |
| `--hostname` | `POUBELMAIL_HOSTNAME` | machine name | Name used in the SMTP banner |
| `--auth user:password` | `POUBELMAIL_AUTH` | none | Credentials of the authenticated SMTP port, SMTP port + 1 (repeatable; space separated in the variable) |
| `--tls-cert`, `--tls-key` | `POUBELMAIL_TLS_CERT`, `POUBELMAIL_TLS_KEY` | none | PEM files; enables `STARTTLS` |
| `--log-level` | `POUBELMAIL_LOG_LEVEL` | `info` | Console verbosity: `debug`, `info`, `warning`, `error` |
| `--log-buffer` | `POUBELMAIL_LOG_BUFFER` | `2000` | Log entries kept in memory for the web UI and `/api/logs` |
| `--quality-dns / --no-quality-dns` | `POUBELMAIL_QUALITY_DNS` | off | Run the DNS-based quality checks by default (needs `quality-dns`) |
| `--quality-plugin MODULE` | `POUBELMAIL_QUALITY_PLUGINS` | none | Module registering quality checks or provider profiles (repeatable; space separated in the variable) |
| `--spell-languages` | `POUBELMAIL_SPELL_LANGUAGES` | `fr,en,de` | Languages of the spell check (comma or space separated, `pyspellchecker` codes) |
| `--reply-relay HOST[:PORT]` | `POUBELMAIL_REPLY_RELAY` | none | SMTP relay sending the PDF replies (without it: direct delivery to the MX of the sender) |
| `--reply-security` | `POUBELMAIL_REPLY_SECURITY` | `starttls` | Encryption towards the relay: `none`, `starttls`, `ssl` |
| `--reply-user`, `--reply-password` | `POUBELMAIL_REPLY_USER`, `POUBELMAIL_REPLY_PASSWORD` | none | Login of the relay |
| `--reply-from` | `POUBELMAIL_REPLY_FROM` | `poubelmail@<hostname>` | Sender address of the PDF replies |
| `--reply-ignore-auto-submitted` | `POUBELMAIL_REPLY_IGNORE_AUTO_SUBMITTED` | off | Also answer messages marked `Auto-Submitted` (`auto-generated`...); `auto-replied` is still never answered |

`--auth-required` is obsolete and ignored: the main SMTP port never requires authentication, port + 1 always does.
`POUBELMAIL_PDF_FONT_DIR` adds a directory searched for the fonts of the PDF export.

Run `poubelmail --help` for the full help.

## Testing with pytest

Install `poubelmail[server]`; the fixtures are registered automatically.

```python
def test_signup_sends_a_welcome_email(poubelmail_server, poubelmail_box):
    # configure your application to send through poubelmail_server.smtp_host / smtp_port
    signup(email=poubelmail_box.address(), smtp_port=poubelmail_server.smtp_port)

    (message,) = poubelmail_box.wait_for_messages(subject="Welcome", timeout=5)
    assert "Hello" in message.text
```

By default an embedded server is started on free ports. Set `POUBELMAIL_URL` (and
`POUBELMAIL_SMTP_HOST` / `POUBELMAIL_SMTP_PORT`) to use a running one, such as the Docker image.
See [docs/api.md](docs/api.md#python-client) for the client library and the fixtures.

## Documentation

- [docs/api.md](docs/api.md): REST API and Python client
- [docs/smtp.md](docs/smtp.md): the SMTP ports (main, authenticated, failure simulations)
- [docs/quality.md](docs/quality.md): quality analysis, providers, plugins
- [docs/pdf.md](docs/pdf.md): PDF export
- [docs/reply.md](docs/reply.md): reply option (PDF sent back to the sender)
- [docs/docker.md](docs/docker.md): Docker image and systemd service

## Development

```console
make install       # create .venv and install the project with the dev dependencies
make check         # ruff + tests
make build         # wheel and source distribution in dist/
make help          # every target
```

The CI pipeline is in `.circleci/config.yml`: ruff, the tests on Python 3.10 to 3.14, the build of the wheel and
of the source distribution, and a smoke test of the Docker image.

Layout:

```text
src/poubelmail/          the server (SMTP, storage, REST API, web UI, CLI)
src/poubelmail_client/   the API client and the pytest plugin (standard library only)
tests/                   the test suite
contrib/                 systemd unit and its settings file
.circleci/               CircleCI pipeline
docs/                    documentation
```

The two packages are built into the same distribution. The client package has no dependency, so
`pip install poubelmail` is enough in a project that only needs to read mailboxes.

