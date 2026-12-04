# syntax=docker/dockerfile:1

# ---- build stage: build the wheels of poubelmail and of its dependencies ----
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[server]"
# Fail the build if the web UI assets are missing from the wheel.
RUN python -c "import glob, zipfile; w = zipfile.ZipFile(glob.glob('/wheels/poubelmail-*.whl')[0]).namelist(); \
missing = [f for f in ('index.html', 'logo.png', 'favicon.ico', 'favicon.png', 'apple-touch-icon.png') \
if 'poubelmail/static/' + f not in w]; assert not missing, 'missing from the wheel: %s' % missing"

# ---- runtime stage ----
FROM python:3.13-slim

LABEL org.opencontainers.image.title="poubelmail" \
      org.opencontainers.image.description="Local Mailinator-like SMTP server with a web UI and a REST API, to test email sending"

RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin poubelmail \
    && mkdir /data \
    && chown poubelmail:poubelmail /data

COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels "poubelmail[server]" \
    && rm -rf /wheels

# Inside the container the server listens on all interfaces; publish the ports you need
# (and bind them to 127.0.0.1 on the host) with `docker run -p`.
ENV POUBELMAIL_HOST=0.0.0.0 \
    POUBELMAIL_SMTP_PORT=9025 \
    POUBELMAIL_WEB_PORT=9080 \
    POUBELMAIL_DB=/data/poubelmail.db \
    PYTHONUNBUFFERED=1

USER poubelmail
VOLUME ["/data"]
# 9025 SMTP, 9026 SMTP simulating a refused connection, 9027 SMTP simulating a refused EHLO, 9080 web.
EXPOSE 9025 9026 9027 9080

HEALTHCHECK --interval=90s --timeout=15s --start-period=10s --retries=3 --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ['POUBELMAIL_WEB_PORT'], timeout=3)"]

# Every option can be given as a command line argument or as a POUBELMAIL_* variable.
ENTRYPOINT ["poubelmail"]
