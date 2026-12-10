# SMTP ports

poubelmail listens on several consecutive SMTP ports (default `9025`, set with `--smtp-port`):

| Port | Role |
|---|---|
| `smtp_port` (9025) | The mail server. **No authentication**: any client can send. `AUTH` is not offered. |
| `smtp_port + 1` (9026) | The same server with a **mandatory authentication** (`AUTH PLAIN` or `AUTH LOGIN`). |
| `smtp_port + 2` (9027) | Simulates a refused connection: `421` instead of the greeting (`SMTPConnectError`). |
| `smtp_port + 3` (9028) | Simulates a refused `EHLO` / `HELO`: `550` (`SMTPHeloError`). |

## The authenticated port

- It uses the credentials that are already defined: `--auth user:password` (or
  `POUBELMAIL_AUTH`), `POST /api/auths`, `PUT /api/auths/<user>` and the *SMTP credentials* panel
  of the web interface. They are read at each connection, so a credential created or deleted
  through the API applies at once.
- **While no credential is defined it refuses every connection**, with
  `421 4.3.2 No SMTP credential is defined: connection refused` (the client gets an
  `SMTPConnectError`), and logs a warning. Creating the first credential opens the port,
  deleting the last one closes it again.
- Without a valid login the client gets `530 5.7.0 Authentication required` at `MAIL FROM`;
  a wrong password gets `535`. A message sent after a login is traced as `ESMTPA` in its
  `Received` header.
- `--tls-cert` / `--tls-key` give `STARTTLS` on this port too, like on the main one.
- Messages go to the same mailboxes as the ones received on the main port.
- If the port is already in use the server still starts, without this listener, and a warning
  says so (the same rule as the failure ports).

## Changes from the earlier versions

- The main port no longer requires nor offers authentication. The option `--auth-required`
  (`POUBELMAIL_AUTH_REQUIRED`) is obsolete: it is accepted and ignored, with a warning.
- The two failure ports moved from `smtp_port + 1` / `+ 2` to `+ 2` / `+ 3`
  (`noconnect_port`, `heloerror_port`), because `+ 1` is now the authenticated port.
  The pytest plugin exposes `poubelmail_server.auth_port`, `.noconnect_port` and `.heloerror_port`.
- `GET /api/auths` returns `auth_port` and `auth_defined` instead of `auth_required`, and
  `GET /health` returns `auth_port`.
- The Docker image exposes `9025 9026 9027 9028 9080`; publish `9026` to reach the
  authenticated port.

## systemd

`contrib/poubelmail.service` and `contrib/poubelmail.default` (`/etc/default/poubelmail`)
publish the five ports of the container. New setting: `POUBELMAIL_HOST_AUTH_PORT` (9026). The
host ports of the failure simulations default to 9027 and 9028 now, and `POUBELMAIL_AUTH_REQUIRED`
is no longer forwarded: if your `/etc/default/poubelmail` sets `POUBELMAIL_HOST_NOCONNECT_PORT=9026`
or `POUBELMAIL_HOST_HELOERROR_PORT=9027`, change them, or the container fails to start on a
port that is already used.
