# syntax=docker/dockerfile:1

# Languages of the spell check of the quality analysis (comma separated pyspellchecker codes:
# fr, en, de, es, it, nl, pt...). Only their dictionaries are kept in the image, and they are
# the languages checked at runtime (POUBELMAIL_SPELL_LANGUAGES, overridable with `docker run -e`
# to any subset). Example: docker build --build-arg SPELL_LANGUAGES=fr,en,es .
ARG SPELL_LANGUAGES=fr,en,de

# ---- build stage: build the wheels of poubelmail and of its dependencies ----
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
# "quality-dns" brings dnspython (DNS checks, direct delivery of the PDF replies), "spelling"
# pyspellchecker and "pdf" reportlab (pure Python / wheels: no build tools).
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[server,quality-dns,spelling,pdf]"
# Fail the build if the web UI assets are missing from the wheel.
RUN python -c "import glob, zipfile; w = zipfile.ZipFile(glob.glob('/wheels/poubelmail-*.whl')[0]).namelist(); \
missing = [f for f in ('index.html', 'logo.png', 'favicon.ico', 'favicon.png', 'apple-touch-icon.png') \
if 'poubelmail/static/' + f not in w]; assert not missing, 'missing from the wheel: %s' % missing"

# ---- runtime stage ----
FROM python:3.13-slim
ARG SPELL_LANGUAGES

LABEL org.opencontainers.image.title="poubelmail" \
      org.opencontainers.image.description="Local Mailinator-like SMTP server with a web UI and a REST API, to test email sending" \
      org.opencontainers.image.spell-languages="${SPELL_LANGUAGES}"

RUN useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin poubelmail \
    && mkdir /data \
    && chown poubelmail:poubelmail /data

# DejaVu fonts: the PDF export prints accents, Greek and Cyrillic correctly with them
# (POUBELMAIL_PDF_FONT_DIR adds another directory to look into).
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels "poubelmail[server,quality-dns,spelling,pdf]" \
    && rm -rf /wheels
# Keep only the dictionaries of SPELL_LANGUAGES (fails the build if one does not exist).
RUN python -m poubelmail.quality.spelling "${SPELL_LANGUAGES}"

# Inside the container the server listens on all interfaces; publish the ports you need
# (and bind them to 127.0.0.1 on the host) with `docker run -p`.
ENV POUBELMAIL_HOST=0.0.0.0 \
    POUBELMAIL_SMTP_PORT=9025 \
    POUBELMAIL_WEB_PORT=9080 \
    POUBELMAIL_DB=/data/poubelmail.db \
    POUBELMAIL_SPELL_LANGUAGES=${SPELL_LANGUAGES} \
    PYTHONUNBUFFERED=1

USER poubelmail
VOLUME ["/data"]
# 9025 SMTP, 9026 SMTP with mandatory authentication, 9027 SMTP simulating a refused connection,
# 9028 SMTP simulating a refused EHLO, 9080 web.
EXPOSE 9025 9026 9027 9028 9080

HEALTHCHECK --interval=90s --timeout=15s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ['POUBELMAIL_WEB_PORT'], timeout=3)"]

# Every option can be given as a command line argument or as a POUBELMAIL_* variable, including
# the STARTTLS files (POUBELMAIL_TLS_CERT / _KEY, paths inside the container), the quality
# plugins (POUBELMAIL_QUALITY_PLUGINS), the DNS checks (POUBELMAIL_QUALITY_DNS) and the PDF reply
# relay (POUBELMAIL_REPLY_RELAY / _FROM / _USER / _PASSWORD / _SECURITY / _IGNORE_AUTO_SUBMITTED).
ENTRYPOINT ["poubelmail"]
