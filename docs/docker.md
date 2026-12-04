# Docker image and systemd service

The `Dockerfile` builds a small image (Python slim, non-root user) that runs `poubelmail`.

| Inside the container | Value |
| --- | --- |
| SMTP port | `9025` |
| SMTP port simulating a refused connection (`SMTPConnectError`) | `9026` (SMTP port + 1) |
| SMTP port simulating a refused `EHLO` (`SMTPHeloError`) | `9027` (SMTP port + 2) |
| Web UI and API port | `9080` |
| Database | `/data/poubelmail.db` (volume `/data`) |
| User | `poubelmail` (uid 10001) |
| Entry point | `poubelmail` (every option is available as an argument or a `POUBELMAIL_*` variable) |

## Build

```console
make docker-build                  # docker build -t poubelmail:latest .
make docker-build TAG=0.1.0        # another tag
```

## Run

```console
docker run --rm --name poubelmail \
    -p 127.0.0.1:9025:9025 -p 127.0.0.1:9026:9026 -p 127.0.0.1:9027:9027 \
    -p 127.0.0.1:9080:9080 \
    -v poubelmail-data:/data \
    poubelmail:latest
```

`make docker-run` does the same. Then:

- SMTP: `localhost:9025`
- SMTP failure simulation: `localhost:9026` (connection refused) and `localhost:9027` (`EHLO` refused), see the
  [README](../README.md#connection-and-transaction-failures); publish them only if you use them
- web UI and API: <http://localhost:9080>

Binding the published ports to `127.0.0.1` keeps the service reachable from your machine only.
The server inside the container listens on `0.0.0.0` (that is what makes the published ports work), so
**do not publish the ports on a public interface**: the web UI and the API have no access control.

### Settings

Pass options as environment variables (`-e`) or as arguments after the image name:

```console
docker run --rm -p 127.0.0.1:9025:9025 -p 127.0.0.1:9026:9026 -p 127.0.0.1:9027:9027 \
    -p 127.0.0.1:9080:9080 -v poubelmail-data:/data \
    -e POUBELMAIL_MAX_SIZE=1M \
    -e POUBELMAIL_RETENTION_DAYS=7 \
    -e POUBELMAIL_MAX_MESSAGES=1000 \
    poubelmail:latest --log-level debug
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `POUBELMAIL_MAX_SIZE` | `100k` | Default maximum message size |
| `POUBELMAIL_RETENTION_DAYS` | `30` | Delete older messages and log entries (`0` = keep) |
| `POUBELMAIL_MAX_MESSAGES` | `200` | Maximum stored messages (`0` = unlimited) |
| `POUBELMAIL_HOSTNAME` | container host name | Host name in the SMTP banner |
| `POUBELMAIL_AUTH_REQUIRED` | `false` | Require SMTP authentication |
| `POUBELMAIL_AUTH` | none | Credentials `user:password`, space separated |
| `POUBELMAIL_LOG_LEVEL` | `info` | Console (`docker logs`) verbosity: `debug`, `info`, `warning`, `error` |
| `POUBELMAIL_LOG_BUFFER` | `2000` | Log entries kept in memory for the web UI "Logs" page |
| `POUBELMAIL_TLS_CERT`, `POUBELMAIL_TLS_KEY` | none | Certificate and key (PEM) inside the container |

The listening ports and `POUBELMAIL_HOST` / `POUBELMAIL_DB` are already set by the image. To use other
ports on your machine, change the *published* port (`-p 127.0.0.1:2525:9025`) and leave the container ports alone.
The two failure ports are always the SMTP port + 1 and + 2 *inside* the container (`9026`, `9027`): if you
publish the SMTP port as `2525`, publish them as `2526` and `2527` so that your tests can keep the same convention.

### Data

The database lives in the `/data` volume. Without `-v`, Docker creates an anonymous volume, so the messages
survive a restart of the same container but not `docker run --rm`. Use a named volume (as above) to keep them.
For a throw-away instance, simply do not mount anything.

To use a bind mount, make the directory writable by uid 10001:

```console
mkdir -p ./poubelmail-data && sudo chown 10001 ./poubelmail-data
docker run --rm ... -v "$PWD/poubelmail-data:/data" poubelmail:latest
```

### STARTTLS

Mount a certificate and a key, and point the settings to them:

```console
docker run --rm ... -v "$PWD/certs:/certs:ro" \
    -e POUBELMAIL_TLS_CERT=/certs/cert.pem -e POUBELMAIL_TLS_KEY=/certs/key.pem \
    poubelmail:latest
```

A self-signed certificate is enough for tests; make your SMTP client skip the verification, or trust it.

### Health check

The image declares a `HEALTHCHECK` that calls `GET /health`. `docker ps` shows `healthy` once the server is up.

### Docker Compose

```yaml
services:
  poubelmail:
    image: poubelmail:latest
    ports:
      - "127.0.0.1:9025:9025"
      - "127.0.0.1:9026:9026"
      - "127.0.0.1:9027:9027"
      - "127.0.0.1:9080:9080"
    volumes:
      - poubelmail-data:/data
    environment:
      POUBELMAIL_MAX_SIZE: 1M
    restart: unless-stopped

volumes:
  poubelmail-data:
```

Other containers of the same Compose project reach it at `poubelmail:9025` (SMTP, and `9026` / `9027` for the
failure simulation) and `poubelmail:9080` (API), without publishing any port.

### Using it from the tests

```console
POUBELMAIL_URL=http://localhost:9080 POUBELMAIL_SMTP_PORT=9025 pytest
```

The `poubelmail_server` pytest fixture then uses the container instead of an embedded server
(see [api.md](api.md#pytest-fixtures)).

## systemd service

`contrib/poubelmail.service` runs the image with Docker under systemd: it starts after Docker, restarts
the container when it fails, and stops it cleanly (`docker stop`, so the SQLite database is closed properly).

### Install

1. Build the image on the machine that runs the service (`make docker-build`), or load it from a registry.
2. Install and start the service:

   ```console
   make install-service
   ```

   This copies the unit to `/etc/systemd/system/poubelmail.service`, creates `/etc/default/poubelmail` if it
   does not exist (all its settings are commented out), then runs `systemctl enable --now poubelmail`.

3. Check it:

   ```console
   systemctl status poubelmail
   journalctl -u poubelmail -f
   curl -s localhost:9080/health
   ```

By hand, without `make`:

```console
sudo install -m 0644 contrib/poubelmail.service /etc/systemd/system/
sudo install -m 0644 contrib/poubelmail.default /etc/default/poubelmail
sudo systemctl daemon-reload
sudo systemctl enable --now poubelmail
```

### Configure

Edit `/etc/default/poubelmail` (`NAME=value`, no quotes), then `sudo systemctl restart poubelmail`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `POUBELMAIL_IMAGE` | `poubelmail:latest` | Image to run |
| `POUBELMAIL_VOLUME` | `poubelmail-data` | Docker volume holding the database |
| `POUBELMAIL_HOST_BIND` | `127.0.0.1` | Host address the ports are published on |
| `POUBELMAIL_HOST_SMTP_PORT` | `9025` | SMTP port on the host |
| `POUBELMAIL_HOST_NOCONNECT_PORT` | `9026` | Host port of the refused-connection simulation (container port `9026`) |
| `POUBELMAIL_HOST_HELOERROR_PORT` | `9027` | Host port of the refused-`EHLO` simulation (container port `9027`) |
| `POUBELMAIL_HOST_WEB_PORT` | `9080` | Web UI and API port on the host |
| `POUBELMAIL_MAX_SIZE`, `POUBELMAIL_RETENTION_DAYS`, `POUBELMAIL_MAX_MESSAGES`, `POUBELMAIL_HOSTNAME`, `POUBELMAIL_AUTH_REQUIRED`, `POUBELMAIL_AUTH`, `POUBELMAIL_LOG_LEVEL`, `POUBELMAIL_LOG_BUFFER` | image defaults | Forwarded to the container when they are set |

### Uninstall

```console
make uninstall-service
docker volume rm poubelmail-data      # optional: also delete the stored messages
```
