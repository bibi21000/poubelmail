# Reply option: send the PDF of each message back to its sender

A mailbox (a *user*) can have the **reply** option. Every message it receives is then answered,
in the background, with an email to the sender that carries the [PDF export](pdf.md) of the
message: headers, text, HTML, raw source, attachments and the detailed quality report of every
provider. The quality report follows the settings of the mailbox.

It is meant for tests such as "I send a campaign from my application and I want the full report
in my inbox": create the mailbox with the option, use it as a recipient, read the PDF.

## Turning it on

- **Web interface**: *Users*, tick **Reply: email the PDF of each received message to its sender**.
  Mailboxes with the option show a *reply* badge.
- **API**: `POST /api/users` (or `PUT`/`PATCH /api/users/<name>`) with `"reply": true`.
  `PUT` and `PATCH` keep the current value when `reply` is not sent. `GET /api/users/<name>`
  returns it.
- **Client**: `client.create_user("alice", reply=True)`, `client.update_user("alice", reply=False)`.

```bash
curl -X POST localhost:9080/api/users -H 'Content-Type: application/json' \
     -d '{"name": "alice", "reply": true}'
```

The option is refused (400) when the server cannot send replies: it needs `reportlab`
(`pip install 'poubelmail[pdf]'`, included in the Docker image) and either an outgoing relay or
dnspython. `GET /health` shows `"reply_available"`.

## How the reply leaves

| Option (env var) | Meaning |
|---|---|
| `--reply-relay HOST[:PORT]` (`POUBELMAIL_REPLY_RELAY`) | SMTP relay used for every reply. Default port: 587 with `starttls`, 465 with `ssl`, 25 with `none` |
| `--reply-security none\|starttls\|ssl` (`POUBELMAIL_REPLY_SECURITY`) | `starttls` (default) encrypts when the relay offers it and checks its certificate; `ssl` is implicit TLS |
| `--reply-user`, `--reply-password` (`POUBELMAIL_REPLY_USER`, `POUBELMAIL_REPLY_PASSWORD`) | login of the relay |
| `--reply-from ADDRESS` (`POUBELMAIL_REPLY_FROM`) | sender of the replies (default `poubelmail@<hostname>`) |
| `--reply-ignore-auto-submitted` (`POUBELMAIL_REPLY_IGNORE_AUTO_SUBMITTED`) | also answer messages marked `Auto-Submitted` (see below) |

Without `--reply-relay` the reply goes straight to the MX servers of the sender's domain, on
port 25 (needs dnspython: `pip install 'poubelmail[quality-dns]'`). Many networks block outgoing
port 25 and many servers refuse mail from unknown hosts: a relay is the reliable way.

```bash
poubelmail --reply-relay smtp.example.com --reply-user bot --reply-password '...' \
           --reply-from tests@example.com
```

## What is sent

- To: the **SMTP envelope sender** of the received message (`MAIL FROM`), not the `From` header.
- Subject: `Re: <subject>`; `In-Reply-To` and `References` point to the original `Message-ID`.
- A short text with the quality score, and the PDF as attachment (`<box>-<id>-<subject>.pdf`).
- `Auto-Submitted: auto-replied` and `X-Auto-Response-Suppress: All`.

## When nothing is sent

A message is **not** answered when:

- its sender is empty (`MAIL FROM:<>`: bounces and automatic messages), invalid, `mailer-daemon`
  or `postmaster`, or the reply address itself;
- it carries `Auto-Submitted` with any value other than `no`: two servers (or two mailboxes with
  the option) can never answer each other in a loop. Applications often add `Auto-Submitted:
  auto-generated` to their notifications: the log then says `no PDF reply for message N of
  <box>: automatic message (Auto-Submitted: auto-generated)`. Start the server with
  `--reply-ignore-auto-submitted` to answer those messages too. Messages marked `auto-replied`
  (the replies of poubelmail and of other servers) are still never answered, so the option cannot
  create a loop;
- the same sender has already received 20 replies in the last hour.

Replies are sent from a background queue, so a slow or broken relay never delays the SMTP
session, and a failure never loses the message. Every attempt (`sent`, `skipped` with the
reason, `failed` with the error) is listed by `GET /api/replies` (`?box=alice` to filter,
newest first; the last 200 are kept in memory) and in the server logs.

Mind that answering the sender of any received message is *backscatter* if somebody else's
address is forged as sender: use the option on mailboxes only you use.
