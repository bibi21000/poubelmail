# REST API and Python client

The API is served on the web port (default `9080`). Responses are JSON unless stated otherwise. There is
no authentication on the API. All examples use `curl` against `http://localhost:9080`.

- [Concepts](#concepts)
- [Mailboxes and messages](#mailboxes-and-messages)
- [Users and size limits](#users-and-size-limits)
- [SMTP credentials](#smtp-credentials)
- [Server logs](#server-logs)
- [Server status](#server-status)
- [Python client](#python-client)
- [pytest fixtures](#pytest-fixtures)

## Concepts

**Mailbox.** The mailbox of an address is its local part in lower case: `Alice@One.com` and `alice@two.org`
both go to `alice`. The domain is ignored. A mailbox exists as soon as it holds a message or a [user](#users-and-size-limits) was created for it.

**Message kinds.** `kind` is `message` for a delivered message and `rejected` for the envelope of a
message that the server refused (see the special users in the [README](../README.md#special-mailboxes)).
Rejected envelopes are stored in the **sender's** mailbox.

**Headers.** A delivered message is stored with the `Return-Path` and `Received` headers that the server
adds at delivery.

**Retention.** Messages older than the retention period (30 days by default) are removed, and only the most
recent messages (200 by default, all mailboxes together) are kept.

**Routes.** The short routes `/api/<box>/...` work for every mailbox name except `boxes`, `auths`, `users` and
`logs`, which are API words. The longer form `/api/boxes/<box>/...` accepts **any** name and is what the
client library uses. Both forms are shown below as `/api/<box>`.

## Mailboxes and messages

### `GET /api/boxes`: list the mailboxes

```console
$ curl -s localhost:9080/api/boxes
[{"name": "alice", "count": 2, "last_received": "2026-12-02T14:10:17.895412+00:00", "max_size": null}]
```

`max_size` is the size limit configured for the user, or `null` (default limit).

### `GET /api/<box>`: list the messages of a mailbox

Newest first. Query parameters (all optional, combined with AND):

| Parameter | Meaning |
| --- | --- |
| `q` | Text searched (case-insensitive) in the subject, the sender, the recipients and the body (HTML is reduced to its text) |
| `from` | Text searched in the sender (envelope sender and `From` header) |
| `to` | Text searched in the recipient address |
| `subject` | Text contained in the subject |
| `since` | Only messages received **after** this moment: epoch seconds (`1796220617.9`) or ISO 8601 (`2026-12-02T14:00:00Z`; no zone means UTC) |
| `since_id` | Only messages whose `id` is greater than this one |
| `kind` | `message` or `rejected` |
| `limit` | Maximum number of messages |
| `order` | `desc` (default) or `asc` |

```console
$ curl -s 'localhost:9080/api/alice?from=shop.com&since=2026-12-02T00:00:00Z'
{
  "box": "alice",
  "count": 1,
  "messages": [
    {
      "id": 7,
      "box": "alice",
      "kind": "message",
      "received_at": "2026-12-02T14:10:17.895412+00:00",
      "timestamp": 1796220617.895412,
      "mail_from": "billing@shop.com",
      "rcpt_to": "alice@example.com",
      "rcpt_tos": ["alice@example.com", "bob@example.com"],
      "from": "Shop <billing@shop.com>",
      "to": "alice@example.com, bob@example.com",
      "subject": "Invoice 42",
      "size": 1534,
      "attachments": 1,
      "smtp_code": null,
      "smtp_reply": null
    }
  ]
}
```

`mail_from` / `rcpt_to` / `rcpt_tos` are the SMTP **envelope** (`MAIL FROM`, `RCPT TO`); `from` / `to` are
the message headers. `rcpt_to` is the recipient that led to this mailbox, `rcpt_tos` lists all of them.
`mail_from` is empty for the null sender.

To fetch **only the new emails**, keep the largest `id` you have seen and ask `?since_id=<id>`, or
keep the `timestamp` of the last message and ask `?since=<timestamp>`. `since_id` is the more reliable of
the two: it cannot be fooled by clocks.

Errors: `400` with `{"error": "..."}` for an invalid `since`, `order` or `kind`.

### `GET /api/<box>/<subject>`: get a message by subject

Returns the complete message, **with its headers**. The subject is matched exactly (case-insensitive) and
must be URL-encoded; a `/` in a subject is written `%2F`.

```console
$ curl -s localhost:9080/api/alice/Invoice%2042
{
  "id": 7,
  "box": "alice",
  "subject": "Invoice 42",
  "...": "(the fields of the list above)",
  "headers": [
    {"name": "Return-Path", "value": "<billing@shop.com>"},
    {"name": "Received", "value": "from [127.0.0.1] ([127.0.0.1]) by localhost with ESMTP; ..."},
    {"name": "Subject", "value": "Invoice 42"}
  ],
  "headers_map": {"return-path": "<billing@shop.com>", "subject": "Invoice 42"},
  "text": "Total: 10 EUR\n",
  "html": "<p>Total: <b>10 EUR</b></p>",
  "attachments": [
    {"index": 0, "filename": "invoice.pdf", "content_type": "application/pdf", "size": 8123}
  ],
  "raw": "Return-Path: <billing@shop.com>\r\nReceived: ..."
}
```

- `headers` keeps the order and the repeated headers (`Received`); header names keep their case.
  `headers_map` is a lower-case dictionary; a repeated header becomes a list.
- When several messages have the same subject the newest is returned; `?index=1` returns the previous one,
  `?index=2` the one before, and so on.
- `?format=raw` returns the raw message instead (`Content-Type: message/rfc822`), ready to be saved as `.eml`.
- `404` when no message matches.

### `GET /api/<box>/id/<id>`: get a message by id

Same response and same `?format=raw` option as above. The id comes from the list.

### `GET /api/<box>/id/<id>/attachment/<n>`: download an attachment

`n` is the `index` of the attachment in `attachments` (starting at 0). The response body is the decoded file,
with its content type and a `Content-Disposition: attachment; filename=...` header.

```console
curl -s -OJ localhost:9080/api/alice/id/7/attachment/0
```

### `DELETE /api/<box>/id/<id>`: delete a message

```json
{"box": "alice", "id": 7, "deleted": true}
```

### `DELETE /api/<box>`: empty a mailbox

```json
{"box": "alice", "deleted": 3}
```

## Users and size limits

By default a message may be up to `--max-size` (100 KiB) for every mailbox. A **user** gives one mailbox its
own limit, which may be lower or higher than the default.

### `POST /api/users`: create a user

```console
$ curl -s -X POST localhost:9080/api/users -H 'Content-Type: application/json' \
       -d '{"name": "bob", "max_size": "250k"}'
{"name": "bob", "max_size": 256000, "created": true}
```

- `name` is the mailbox name (no domain, no `/`).
- `max_size` is optional: a number of bytes or a text such as `100k`, `1M` (powers of 1024). Without it the
  server default (100 KiB) is used.
- `201` when created, `200` when an existing user is updated; `400` for an invalid name or size.

`PUT /api/users/<name>` creates or updates a user (body `{"max_size": ...}`), `GET /api/users` lists the
users and `DELETE /api/users/<name>` removes one.

### How the limit is applied

- If the sender declares the size (`MAIL FROM:<...> SIZE=n`, which most SMTP libraries do), a recipient whose
  limit is smaller is refused at `RCPT TO` with `552 5.3.4`, and the other recipients are still accepted.
- Otherwise the size is checked after `DATA`: the **whole** message is refused with `552 5.3.4` if any
  recipient's limit is exceeded, and nobody receives it (SMTP cannot answer per recipient after `DATA`).
- In both cases the refusal is recorded in the sender's mailbox (`kind: "rejected"`).
- `EHLO` advertises `SIZE` with the largest limit, read when the connection is opened; a new limit is
  therefore seen by new connections.
- Lines of a message are limited to 1000 bytes by the SMTP standard (`500 Line too long`).

## SMTP credentials

Credentials are used by `AUTH PLAIN` and `AUTH LOGIN`. They can also be managed in the web UI with the
"SMTP auth" button (list, add, change a password, delete). Authentication is **optional** unless the server is
started with `--auth-required`; when credentials are presented they are always checked. Credentials given with
`--auth user:password` are created at startup.

| Route | Body | Result |
| --- | --- | --- |
| `GET /api/auths` | | `{"auth_required": false, "auths": [{"username": "bob", "created_at": "..."}]}` (passwords are never returned) |
| `POST /api/auths` | `{"username": "bob", "password": "secret"}` | `201` created, `200` password updated |
| `PUT /api/auths/<username>` | `{"password": "secret"}` | same |
| `DELETE /api/auths/<username>` | | `404` if unknown |

```console
curl -s -X POST localhost:9080/api/auths -H 'Content-Type: application/json' \
     -d '{"username": "bob", "password": "secret"}'
```

Passwords are stored in clear text in the SQLite database: this is a test tool.

## Server logs

The server keeps its most recent log entries in memory (2000 by default, `--log-buffer`). They are shown in the web
UI ("Logs" button) and returned by the API. They cover the SMTP connections, the commands received (`>>`, level
`info`), the replies sent (`<<`, level `debug`), the messages stored or refused, the authentications and the
errors. Syntax errors refused by the server, such as an invalid address, are `warning` entries that say why.

Entries older than the message retention period (`--retention-days`, 30 days by default, `0` = keep) are deleted
as well, whatever the buffer size: the same duration applies to the emails and to the logs.

### `GET /api/logs`: read the logs

Oldest first. Query parameters (all optional):

| Parameter | Meaning |
| --- | --- |
| `level` | Minimum level: `debug` (default), `info`, `warning` or `error` |
| `q` | Text searched (case-insensitive) in the message and the logger name |
| `since_id` | Only entries whose `id` is greater than this one (to read what is new) |
| `limit` | Keep only the most recent entries (default 500, maximum 5000) |

```console
$ curl -s 'localhost:9080/api/logs?level=warning&limit=1'
{
  "count": 1,
  "last_id": 412,
  "capacity": 2000,
  "entries": [
    {
      "id": 397,
      "timestamp": 1796290593.29,
      "time": "2026-12-03T09:36:33.296085+00:00",
      "level": "warning",
      "logger": "poubelmail.smtp",
      "message": "('127.0.0.1', 47278) refused 'RCPT TO:<alice>': the address has no '@' and no domain"
    }
  ]
}
```

`last_id` is the id of the newest entry of the whole buffer, whatever the filters, and `400` is returned for an
unknown `level` or an invalid `limit` / `since_id`. The loggers are `poubelmail.*` (the server) and `mail.log`
(the SMTP protocol).

### `DELETE /api/logs`: empty the buffer

```json
{"deleted": 412}
```

The ids keep increasing, so a reader polling with `since_id` is not confused.

## Server status

`GET /health` returns `{"status": "ok", "version": ..., "messages": <stored count>, "smtp_port": ...,
"auth_required": ..., "max_size": ..., "retention_days": ..., "max_messages": ...}`. The web UI is served at `/`.

## Python client

The client lives in the `poubelmail_client` package. It has no dependency (standard library only).

```python
from poubelmail_client import PoubelmailClient

client = PoubelmailClient("http://127.0.0.1:9080")   # timeout=10 seconds by default
```

### Reading

| Method | Result |
| --- | --- |
| `boxes()` | list of `Box(name, count, last_received, max_size)` |
| `list_messages(box, text=, sender=, to=, subject=, kind=, since=, since_id=, limit=, newest_first=True)` | list of `MessageSummary` (`since` accepts epoch, ISO string or `datetime`) |
| `get_message(box, id)` | `Message` |
| `get_message_by_subject(box, subject, index=0)` | `Message` |
| `get_raw(box, id)` | the raw message, `bytes` |
| `get_attachment(box, id, index)` | the attachment, `bytes` |
| `delete_message(box, id)`, `clear_box(box)` | |
| `create_user(name, max_size=None)`, `users()`, `delete_user(name)` | |
| `set_auth(username, password)`, `auths()`, `delete_auth(username)` | |
| `health()` | the `/health` dictionary |
| `logs(level="debug", text=, since_id=, limit=)`, `clear_logs()` | list of `LogEntry(id, timestamp, time, level, logger, message)`; number of entries removed |

`box` may be a mailbox name or a full address (`"alice"` and `"Alice@example.com"` are the same box).

A `Message` has `id`, `box`, `kind`, `received_at` (aware `datetime`), `mail_from`, `rcpt_to`, `rcpt_tos`,
`from_`, `to`, `subject`, `size`, `headers` (list of `(name, value)`), `text`, `html`, `attachments`
(`Attachment(index, filename, content_type, size)`) and `raw`; `message.header("X-Foo")` returns a header
value and `message.header_all("Received")` every value. For a rejected envelope, `message.rejected` is true and
`smtp_code` / `smtp_reply` hold the refusal (`smtp_code` is `None` when the server dropped the connection
without a reply: `disconnect*` mailboxes, see the README).

Errors derive from `PoubelmailError` (`.status` is the HTTP status): `NotFoundError` for a 404.

### `wait_for_messages()`

Most tests need to wait until the application under test has sent its email:

```python
messages = client.wait_for_messages(
    "alice",                       # mailbox (optional when recipient is given)
    subject="Welcome",             # exact subject, case-insensitive; or re.compile(r"code is \d{6}")
    recipient="alice@example.com", # a full address must be one of the message recipients
    sender="noreply@app.io",       # substring of the sender
    text="activate",               # text searched in the message
    count=1,                       # how many messages to wait for
    timeout=10.0,                  # seconds
    interval=0.2,                  # polling interval
    since_id=None,                 # ignore messages up to this id
    include_rejected=False,        # also return the rejected envelopes
)
```

- It polls until at least `count` messages match, then returns **complete** `Message` objects, oldest first.
- On timeout it raises `WaitTimeoutError` (a `TimeoutError` too) whose text lists the criteria and how many
  messages were found.
- `box` can be omitted when `recipient` is an address: `client.wait_for_messages(recipient="alice@x.org")`.
- To ignore what an earlier step has already produced, remember the last id and pass it as `since_id`.

```python
(message,) = client.wait_for_messages("alice", subject="Reset your password", timeout=5)
link = re.search(r"https://\S+", message.text).group(0)
```

### `Mailbox`

`client.box("alice")` returns a `Mailbox` bound to the client, with `address(domain="example.com")`,
`messages(**filters)`, `wait_for_messages(**kwargs)` and `clear()`.

## pytest fixtures

Installing the package registers the plugin automatically (`pytest11` entry point).

| Fixture | Scope | Description |
| --- | --- | --- |
| `poubelmail_server` | session | `PoubelmailServerInfo` with `url`, `smtp_host`, `smtp_port`, `noconnect_port` (`smtp_port + 1`), `heloerror_port` (`smtp_port + 2`), `client` and `smtp_connect()` |
| `poubelmail_client` | function | the `PoubelmailClient` of that server |
| `poubelmail_box` | function | a unique, empty `Mailbox` (`test-<random>`), cleared after the test |

```python
def test_welcome_email(poubelmail_server, poubelmail_box):
    # configure your application to send through poubelmail_server.smtp_host / smtp_port
    app.sign_up(email=poubelmail_box.address(), smtp_port=poubelmail_server.smtp_port)

    (message,) = poubelmail_box.wait_for_messages(subject="Welcome", timeout=5)
    assert "Hello" in message.text
```

Which server is used:

- **By default** an embedded server is started for the test session, on free ports, with an in-memory
  database. This needs the server dependencies: `pip install 'poubelmail[server]'`; otherwise the tests
  that use the fixture are skipped with an explanation.
- **An existing server** (for example the Docker image) is used when `POUBELMAIL_URL` is set:

  ```console
  POUBELMAIL_URL=http://localhost:9080 POUBELMAIL_SMTP_PORT=9025 pytest
  ```

  `POUBELMAIL_SMTP_HOST` defaults to the host of the URL and `POUBELMAIL_SMTP_PORT` to `9025`.
