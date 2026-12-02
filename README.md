# poubelmail

A tiny, local **Mailinator-like** mail server for testing the emails your applications send.

Point your application at `localhost:9025`: every message is accepted and stored in the mailbox named
after the recipient (`alice@anything.com` → mailbox `alice`). Read the messages in a web UI, through a
REST API, or from your tests with the bundled client library and pytest fixtures.

poubelmail is a development tool. It has no access control on its web UI and API: use it on
your own machine or on a trusted network.

## Features

- **Faithful SMTP** (built on [aiosmtpd](https://aiosmtpd.readthedocs.io/)): ESMTP, `SIZE`, `8BITMIME`,
  `SMTPUTF8`, `AUTH PLAIN/LOGIN`, optional `STARTTLS`, null sender `MAIL FROM:<>`, `RSET`, `NOOP`, `VRFY`,
  RFC 5321 reply codes, `Return-Path` and `Received` headers added at delivery.
- **Several recipients**: each mailbox gets one copy; a rejected recipient does not prevent the others from
  receiving the message.
- **Failure simulation** with special mailboxes (see below): unknown user, full mailbox, any SMTP error code.
- **Rejected envelopes are kept** in the sender's mailbox, so a test can check what the server refused.
- **Retention**: messages are deleted after 30 days (default) and the total is capped at 200 (default).
  Storage is a SQLite database.
- **Per-user size limit** (100 KiB by default), created through the API.
- **Optional SMTP authentication**, credentials managed through the API.
- **Web UI** (port 9080): mailboxes, messages, HTML/text/headers/raw views, attachments, and the management of
  the SMTP credentials ("SMTP auth" button).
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

The rejected envelope is stored in the **sender's** mailbox (the box of the `MAIL FROM` address, or
`mailer-daemon` for the null sender) with `kind: "rejected"`, the SMTP code and the reply text.

## Install

```console
pip install 'poubelmail[server]'      # server + client
pip install poubelmail                # client library and pytest plugin only
```

Or use the Docker image: see [docs/docker.md](docs/docker.md).

## Quick start

```console
poubelmail                            # SMTP on 127.0.0.1:9025, web UI on http://127.0.0.1:9080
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
| `--retention-days` | `POUBELMAIL_RETENTION_DAYS` | `30` | Delete older messages (`0` = keep) |
| `--max-messages` | `POUBELMAIL_MAX_MESSAGES` | `200` | Maximum stored messages (`0` = unlimited) |
| `--max-size` | `POUBELMAIL_MAX_SIZE` | `100k` | Default maximum message size (`100k`, `1M`, bytes) |
| `--hostname` | `POUBELMAIL_HOSTNAME` | machine name | Name used in the SMTP banner |
| `--auth-required / --no-auth-required` | `POUBELMAIL_AUTH_REQUIRED` | off | Require SMTP authentication |
| `--auth user:password` | `POUBELMAIL_AUTH` | none | SMTP credentials (repeatable; space separated in the variable) |
| `--tls-cert`, `--tls-key` | `POUBELMAIL_TLS_CERT`, `POUBELMAIL_TLS_KEY` | none | PEM files; enables `STARTTLS` |
| `--log-level` | `POUBELMAIL_LOG_LEVEL` | `info` | `debug`, `info`, `warning`, `error` |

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
- [docs/docker.md](docs/docker.md): Docker image and systemd service

## Development

```console
make install       # create .venv and install the project with the dev dependencies
make check         # ruff + tests
make build         # wheel and source distribution in dist/
make help          # every target
```

Layout:

```text
src/poubelmail/          the server (SMTP, storage, REST API, web UI, CLI)
src/poubelmail_client/   the API client and the pytest plugin (standard library only)
tests/                   the test suite
contrib/                 systemd unit and its settings file
docs/                    documentation
```

The two packages are built into the same distribution. The client package has no dependency, so
`pip install poubelmail` is enough in a project that only needs to read mailboxes.
