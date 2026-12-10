"""HTTP side of poubelmail: REST API and web UI (Flask)."""

from __future__ import annotations

import logging
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, request, send_file
from werkzeug.serving import BaseWSGIServer, make_server

from poubelmail import __version__, pdfexport
from poubelmail import reply as reply_mod
from poubelmail.config import ServerConfig, parse_size
from poubelmail.logbuffer import LEVELS, LogBuffer
from poubelmail.mailparse import ParsedMessage, parse_message
from poubelmail.quality import (
    DnsPythonResolver,
    QualityReport,
    Severity,
    UnknownProviderError,
    analyze,
    ensure_plugins,
    spelling,
)
from poubelmail.quality.context import MAIL_TYPES
from poubelmail.quality.registry import SECTION_DESCRIPTIONS
from poubelmail.quality.settings import QualitySettings
from poubelmail.quality.special import PRESETS, is_quality_box, settings_for_box
from poubelmail.storage import ORIGIN_API, ORIGIN_WEB, Storage, StoredMessage, iso

log = logging.getLogger("poubelmail.web")

STATIC_DIR = Path(__file__).parent / "static"
MAX_LOG_LIMIT = 5000
#: Most messages that can be put in one PDF.
MAX_PDF_MESSAGES = 200


def parse_since(value: str) -> float:
    """Parse a ``since`` value: an epoch timestamp or an ISO 8601 date/time (UTC by default)."""
    value = value.strip()
    try:
        return float(value)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid 'since' value: {value!r} (epoch or ISO 8601 expected)") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def summary_dict(message: StoredMessage) -> dict[str, Any]:
    """The JSON representation of a message in a list."""
    return {
        "id": message.id,
        "box": message.box,
        "kind": message.kind,
        "received_at": iso(message.received_at),
        "timestamp": message.received_at,
        "mail_from": message.mail_from,
        "rcpt_to": message.rcpt_to,
        "rcpt_tos": message.rcpt_tos,
        "from": message.from_header,
        "to": message.to_header,
        "subject": message.subject,
        "size": message.size,
        "attachments": message.attachments,
        "smtp_code": message.smtp_code,
        "smtp_reply": message.smtp_reply,
    }


def detail_dict(message: StoredMessage, parsed: ParsedMessage) -> dict[str, Any]:
    """The JSON representation of one message, with headers, bodies and attachments."""
    data = summary_dict(message)
    headers: dict[str, Any] = {}
    for name, value in parsed.headers:
        key = name.lower()
        if key in headers:
            if not isinstance(headers[key], list):
                headers[key] = [headers[key]]
            headers[key].append(value)
        else:
            headers[key] = value
    data.update(
        {
            "headers": [{"name": name, "value": value} for name, value in parsed.headers],
            "headers_map": headers,
            "text": parsed.text,
            "html": parsed.html,
            "attachments": [
                {
                    "index": a.index,
                    "filename": a.filename,
                    "content_type": a.content_type,
                    "size": a.size,
                }
                for a in parsed.attachments
            ],
            "raw": message.raw.decode("utf-8", "replace"),
        }
    )
    return data


def _error(status: int, message: str) -> tuple[Response, int]:
    return jsonify({"error": message}), status


def _int_arg(name: str, default: int | None = None) -> int | None:
    """Read an integer query parameter. Raises ``ValueError`` when it is not an integer."""
    value = request.args.get(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        raise ValueError(f"{name} must be an integer") from None


def _json_body() -> dict[str, Any]:
    body = request.get_json(silent=True)
    if body is None:
        body = request.form.to_dict()
    return body if isinstance(body, dict) else {}


def create_app(
    storage: Storage,
    config: ServerConfig,
    logs: LogBuffer | None = None,
    replies: reply_mod.ReplyService | None = None,
) -> Flask:
    """Build the Flask application."""
    app = Flask(__name__)
    app.json.sort_keys = False  # type: ignore[attr-defined]
    app.json.ensure_ascii = False  # type: ignore[attr-defined]

    resolver_cache: list[DnsPythonResolver] = []

    @dataclass
    class QualityOptions:
        mail_type: str
        providers: list[str] | None
        resolver: DnsPythonResolver | None
        min_severity: Severity
        settings: QualitySettings

    def user_settings(name: str | None) -> QualitySettings:
        """The stored quality settings of a user (the defaults for an unknown user)."""
        if not name:
            return QualitySettings()
        return settings_for_box(name, storage.get_user_quality(name.lower()))

    def quality_options(user: str | None = None) -> QualityOptions:
        """Read ``type``, ``provider``, ``dns`` and ``min_severity`` from the query string.

        The query string wins over the settings of ``user``, which win over the defaults.
        """
        settings = user_settings(user)
        mail_type = request.args.get("type", settings.mail_type or "auto").lower()
        if mail_type not in MAIL_TYPES:
            raise ValueError(f"type must be one of: {', '.join(MAIL_TYPES)}")
        names = [
            n.strip().lower()
            for value in request.args.getlist("provider")
            for n in value.split(",")
            if n.strip()
        ] or list(settings.providers)
        dns_arg = request.args.get("dns")
        default_dns = config.quality_dns if settings.dns is None else settings.dns
        want_dns = default_dns if dns_arg is None else dns_arg.lower() in ("1", "true", "yes", "on")
        resolver = None
        if want_dns:
            if not resolver_cache:
                try:
                    resolver_cache.append(DnsPythonResolver())
                except RuntimeError as exc:
                    raise ValueError(str(exc)) from None
            resolver = resolver_cache[0]
        severity = Severity.parse(
            request.args.get("min_severity") or settings.min_severity or Severity.INFO
        )
        return QualityOptions(mail_type, names or None, resolver, severity, settings)

    def run_quality(message: StoredMessage, options: QualityOptions) -> QualityReport:
        try:
            return analyze(
                message.raw,
                mail_from=message.mail_from,
                rcpt_tos=message.rcpt_tos,
                received_at=message.received_at,
                mail_type=options.mail_type,
                providers=options.providers,
                dns=options.resolver,
                settings=options.settings,
            )
        except UnknownProviderError as exc:
            raise ValueError(str(exc)) from None

    def with_boxes(rule: str):
        """Register a route under both ``/api/boxes/<box>`` (unambiguous) and ``/api/<box>``."""

        def decorator(func):
            app.route(f"/api/boxes/<box>{rule}", methods=func.methods)(func)
            app.route(f"/api/<box>{rule}", methods=func.methods)(func)
            return func

        return decorator

    # ------------------------------------------------------------------ UI / misc

    @app.get("/")
    def index() -> Response:
        return send_file(STATIC_DIR / "index.html")

    @app.get("/favicon.ico")
    @app.get("/favicon.png")
    @app.get("/apple-touch-icon.png")
    @app.get("/logo.png")
    def icon() -> Response:
        path = STATIC_DIR / request.path.lstrip("/")
        if not path.is_file():  # an incomplete installation must not produce a 500 error
            log.warning("static file missing from the installation: %s", path)
            return Response("not found\n", status=404, mimetype="text/plain")
        return send_file(path, max_age=86400)

    @app.get("/health")
    def health():
        return jsonify(
            {
                "status": "ok",
                "version": __version__,
                "messages": storage.count(),
                "smtp_port": config.smtp_port,
                "auth_port": config.auth_port,
                "max_size": config.max_size,
                "retention_days": config.retention_days,
                "max_messages": config.max_messages,
                "reply_available": reply_mod.unavailable_reason(config) is None,
            }
        )

    # ------------------------------------------------------------------ logs

    @app.get("/api/logs")
    def get_logs():
        level = request.args.get("level", "debug").lower()
        if level not in LEVELS:
            return _error(400, f"level must be one of: {', '.join(LEVELS)}")
        try:
            since_id = _int_arg("since_id")
            limit = _int_arg("limit", 500)
        except ValueError as exc:
            return _error(400, str(exc))
        if limit < 1 or limit > MAX_LOG_LIMIT:
            return _error(400, f"limit must be between 1 and {MAX_LOG_LIMIT}")
        entries = (
            logs.entries(level=level, text=request.args.get("q"), since_id=since_id, limit=limit)
            if logs
            else []
        )
        return jsonify(
            {
                "count": len(entries),
                "last_id": logs.last_id if logs else 0,
                "capacity": logs.capacity if logs else 0,
                "entries": [
                    {
                        "id": e.id,
                        "timestamp": e.timestamp,
                        "time": iso(e.timestamp),
                        "level": e.level,
                        "logger": e.logger,
                        "message": e.message,
                    }
                    for e in entries
                ],
            }
        )

    @app.delete("/api/logs")
    def clear_logs():
        return jsonify({"deleted": logs.clear() if logs else 0})

    # ------------------------------------------------------------------ boxes

    @app.get("/api/boxes")
    def list_boxes():
        return jsonify(
            [
                {
                    "name": box.name,
                    "count": box.count,
                    "last_received": iso(box.last_received) if box.last_received else None,
                    "max_size": box.max_size,
                }
                for box in storage.list_boxes()
            ]
        )

    def select_messages(box: str) -> list[StoredMessage]:
        """The messages of ``box`` matching the filters of the query string (list view)."""
        since = parse_since(request.args["since"]) if "since" in request.args else None
        since_id = request.args.get("since_id", type=int)
        limit = request.args.get("limit", type=int)
        order = request.args.get("order", "desc").lower()
        if order not in ("asc", "desc"):
            raise ValueError("order must be 'asc' or 'desc'")
        kind = request.args.get("kind")
        if kind not in (None, "message", "rejected"):
            raise ValueError("kind must be 'message' or 'rejected'")
        return storage.list_messages(
            box,
            text=request.args.get("q"),
            sender=request.args.get("from"),
            to=request.args.get("to"),
            subject=request.args.get("subject"),
            kind=kind,
            since=since,
            since_id=since_id,
            limit=limit,
            newest_first=order == "desc",
        )

    def list_view(box: str):
        box = box.lower()
        try:
            messages = select_messages(box)
        except ValueError as exc:
            return _error(400, str(exc))
        summaries = [summary_dict(m) for m in messages]
        if is_quality_box(box) or request.args.get("quality") in ("1", "true"):
            try:
                options = quality_options(box)
                for summary, message in zip(summaries, messages, strict=True):
                    full = (
                        storage.get_message(box, message.id) if message.kind == "message" else None
                    )
                    if full is not None:
                        summary["quality"] = run_quality(full, options).summary()
            except ValueError as exc:
                return _error(400, str(exc))
        return jsonify({"box": box, "count": len(messages), "messages": summaries})

    list_view.methods = ["GET"]  # type: ignore[attr-defined]
    with_boxes("")(list_view)

    def clear_view(box: str):
        deleted = storage.clear_box(box.lower())
        return jsonify({"box": box.lower(), "deleted": deleted})

    clear_view.methods = ["DELETE"]  # type: ignore[attr-defined]
    with_boxes("")(clear_view)

    # ------------------------------------------------------------------ one message

    def message_response(message: StoredMessage):
        if request.args.get("format") == "raw":
            return Response(message.raw, mimetype="message/rfc822")
        detail = detail_dict(message, parse_message(message.raw))
        if is_quality_box(message.box) and message.kind == "message":
            try:
                options = quality_options(message.box)
                report = run_quality(message, options)
            except ValueError as exc:
                return _error(400, str(exc))
            detail["quality"] = report.to_dict(min_severity=options.min_severity)
        return jsonify(detail)

    def by_id_view(box: str, message_id: int):
        message = storage.get_message(box.lower(), message_id)
        if message is None:
            return _error(404, f"message {message_id} not found in box {box.lower()!r}")
        return message_response(message)

    by_id_view.methods = ["GET"]  # type: ignore[attr-defined]
    with_boxes("/id/<int:message_id>")(by_id_view)

    def delete_by_id_view(box: str, message_id: int):
        if not storage.delete_message(box.lower(), message_id):
            return _error(404, f"message {message_id} not found in box {box.lower()!r}")
        return jsonify({"box": box.lower(), "id": message_id, "deleted": True})

    delete_by_id_view.methods = ["DELETE"]  # type: ignore[attr-defined]
    with_boxes("/id/<int:message_id>")(delete_by_id_view)

    def attachment_view(box: str, message_id: int, index: int):
        message = storage.get_message(box.lower(), message_id)
        if message is None:
            return _error(404, f"message {message_id} not found in box {box.lower()!r}")
        attachments = parse_message(message.raw).attachments
        if not 0 <= index < len(attachments):
            return _error(404, f"attachment {index} not found")
        attachment = attachments[index]
        response = Response(attachment.data, mimetype=attachment.content_type)
        response.headers.set("Content-Disposition", "attachment", filename=attachment.filename)
        return response

    attachment_view.methods = ["GET"]  # type: ignore[attr-defined]
    with_boxes("/id/<int:message_id>/attachment/<int:index>")(attachment_view)

    # ------------------------------------------------------------------ PDF export

    def pdf_ids() -> list[int]:
        """``?ids=1,2,3`` (or repeated ``id=``), without duplicates, in the requested order."""
        ids: list[int] = []
        for value in [*request.args.getlist("ids"), *request.args.getlist("id")]:
            for part in value.split(","):
                if part.strip():
                    try:
                        number = int(part)
                    except ValueError:
                        raise ValueError(f"invalid message id: {part.strip()!r}") from None
                    if number not in ids:
                        ids.append(number)
        return ids

    def pdf_response(box: str, messages: list[StoredMessage]):
        """One PDF with ``messages`` (full messages, raw content included)."""
        if not pdfexport.available():
            return _error(501, "the PDF export needs reportlab: pip install 'poubelmail[pdf]'")
        if not messages:
            return _error(404, f"no message to export in box {box!r}")
        if len(messages) > MAX_PDF_MESSAGES:
            return _error(
                400, f"too many messages for one PDF ({len(messages)} > {MAX_PDF_MESSAGES})"
            )
        try:
            sections = pdfexport.parse_sections(request.args.get("sections"))
            raw_limit = _int_arg("raw_limit", pdfexport.DEFAULT_RAW_LIMIT)
            if raw_limit is None or raw_limit < 0:
                raise ValueError("raw_limit must be a positive integer (0: no limit)")
            options = quality_options(box) if "quality" in sections else None
        except ValueError as exc:
            return _error(400, str(exc))
        entries = []
        for message in messages:
            parsed = parse_message(message.raw) if message.kind == "message" else ParsedMessage()
            quality = None
            if options is not None and message.kind == "message":
                quality = run_quality(message, options).to_dict(min_severity=options.min_severity)
            entries.append(
                pdfexport.PdfEntry(detail_dict(message, parsed), quality, parsed.attachments)
            )
        title = request.args.get("title", "").strip()
        data = pdfexport.build_pdf(
            entries, options=pdfexport.PdfOptions(sections, raw_limit, title)
        )
        if len(messages) == 1:
            stem = re.sub(r"[^A-Za-z0-9._-]+", "-", messages[0].subject).strip("-")[:60]
            name = f"{box}-{messages[0].id}" + (f"-{stem}" if stem else "")
        else:
            name = f"{box}-{len(messages)}-messages"
        disposition = "inline" if request.args.get("inline") in ("1", "true") else "attachment"
        response = Response(data, mimetype="application/pdf")
        response.headers.set("Content-Disposition", disposition, filename=f"{name}.pdf")
        return response

    def pdf_one_view(box: str, message_id: int):
        """The PDF of one message."""
        box = box.lower()
        message = storage.get_message(box, message_id)
        if message is None:
            return _error(404, f"message {message_id} not found in box {box!r}")
        return pdf_response(box, [message])

    pdf_one_view.methods = ["GET"]  # type: ignore[attr-defined]
    with_boxes("/id/<int:message_id>/pdf")(pdf_one_view)

    def pdf_many_view(box: str):
        """One PDF with the messages ``?ids=1,2,3`` (in this order) or all those of the box.

        Without ``ids`` the filters of the list view apply (``q``, ``from``, ``since``...).
        """
        box = box.lower()
        try:
            ids = pdf_ids()
            if ids:
                found = {i: storage.get_message(box, i) for i in ids}
                missing = [i for i, m in found.items() if m is None]
                if missing:
                    ids_text = ", ".join(map(str, missing))
                    return _error(404, f"message(s) {ids_text} not found in box {box!r}")
                messages = [m for m in found.values() if m is not None]
            else:
                messages = [
                    full
                    for m in select_messages(box)
                    if (full := storage.get_message(box, m.id)) is not None
                ]
        except ValueError as exc:
            return _error(400, str(exc))
        return pdf_response(box, messages)

    pdf_many_view.methods = ["GET"]  # type: ignore[attr-defined]
    with_boxes("/pdf")(pdf_many_view)

    def by_subject_view(box: str, subject: str):
        """The email whose subject equals ``subject`` (newest first, ``?index=`` to pick)."""
        index = request.args.get("index", default=0, type=int)
        matches = storage.find_by_subject(box.lower(), subject)
        if not matches:
            return _error(404, f"no message with subject {subject!r} in box {box.lower()!r}")
        if not 0 <= index < len(matches):
            return _error(404, f"only {len(matches)} message(s) match, index {index} is invalid")
        return message_response(matches[index])

    by_subject_view.methods = ["GET"]  # type: ignore[attr-defined]
    with_boxes("/<path:subject>")(by_subject_view)

    # ------------------------------------------------------------------ quality

    def quality_view(box: str, message_id: int):
        """Deliverability report of a message: score, problems, recommendations per provider."""
        message = storage.get_message(box.lower(), message_id)
        if message is None:
            return _error(404, f"message {message_id} not found in box {box.lower()!r}")
        if message.kind != "message":
            return _error(400, "a rejected-envelope record has no content to analyse")
        try:
            options = quality_options(box)
            report = run_quality(message, options)
        except ValueError as exc:
            return _error(400, str(exc))
        return jsonify(report.to_dict(min_severity=options.min_severity))

    quality_view.methods = ["GET"]  # type: ignore[attr-defined]
    with_boxes("/id/<int:message_id>/quality")(quality_view)

    @app.post("/api/quality/analyze")
    def quality_analyze():
        """Analyse a raw RFC 5322 message sent as the request body (no SMTP needed)."""
        body = request.get_data()
        if not body.strip():
            return _error(400, "the request body must be the raw message (message/rfc822)")
        try:
            options = quality_options(request.args.get("user"))
            report = analyze(
                re.sub(rb"\r?\n", b"\r\n", body),
                mail_from=request.args.get("mail_from", ""),
                rcpt_tos=request.args.getlist("rcpt"),
                mail_type=options.mail_type,
                providers=options.providers,
                dns=options.resolver,
                settings=options.settings,
            )
        except ValueError as exc:
            return _error(400, str(exc))
        return jsonify(report.to_dict(min_severity=options.min_severity))

    @app.get("/api/quality/plugins")
    def quality_plugins():
        """The checks and the provider profiles currently registered."""
        registry = ensure_plugins()
        return jsonify(
            {
                "checks": [
                    {
                        "id": c.id,
                        "category": c.category,
                        "description": c.description,
                        "builtin": c.builtin,
                        "section": c.section,
                    }
                    for c in registry.checks.values()
                ],
                "spelling": {
                    "available": spelling.available(),
                    "languages": list(spelling.languages()),
                    "installed": spelling.installed_languages(),
                },
                "sections": [
                    {"name": name, "description": text} for name, text in SECTION_DESCRIPTIONS
                ],
                "presets": [
                    {"mailbox": mailbox, "sections": list(sections)}
                    for mailbox, sections in PRESETS
                ],
                "providers": [
                    {
                        "name": p.name,
                        "title": p.title or p.name,
                        "domains": list(p.domains),
                        "docs_url": p.docs_url,
                        "guidelines": list(p.guidelines),
                    }
                    for p in registry.providers.values()
                ],
            }
        )

    # ------------------------------------------------------------------ users

    def user_dict(user: dict[str, Any]) -> dict[str, Any]:
        return {
            "name": user["name"],
            "max_size": user["max_size"],
            "created_at": iso(user["created_at"]),  # type: ignore[arg-type]
            "quality": QualitySettings.from_dict(user["quality"]).to_dict(),  # type: ignore[arg-type]
            "effective_sections": settings_for_box(str(user["name"]), user["quality"]).sections,  # type: ignore[arg-type]
            "origin": user["origin"],
            "reply": bool(user.get("reply")),
            "special": "quality" if is_quality_box(str(user["name"])) else None,
        }

    def request_origin() -> str:
        """``web`` when the request comes from the web UI (``X-Poubelmail-Source: web``)."""
        return ORIGIN_WEB if request.headers.get("X-Poubelmail-Source") == "web" else ORIGIN_API

    def clean_user_name(name: str) -> str | None:
        name = name.strip().lower()
        return None if not name or "/" in name or "@" in name else name

    def parse_quality(value: Any, current: dict[str, Any] | None = None):
        """Validate a ``quality`` object; with ``current``, merge it (``null`` resets a key)."""
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("'quality' must be a JSON object")
        merged = {**current, **value} if current is not None else dict(value)
        if current is not None:
            merged = {k: v for k, v in merged.items() if k not in value or value[k] is not None}
        return QualitySettings.from_dict(merged, ensure_plugins()).to_dict()

    def parse_reply(value: Any) -> bool:
        """Validate the ``reply`` option (PDF reply to the sender of each message)."""
        if value is None:
            return False
        if isinstance(value, str):
            text = value.strip().lower()
            if text not in ("true", "false", "1", "0", "yes", "no", "on", "off", ""):
                raise ValueError("'reply' must be true or false")
            value = text in ("true", "1", "yes", "on")
        if not isinstance(value, bool):
            raise ValueError("'reply' must be true or false")
        if value and (reason := reply_mod.unavailable_reason(config)):
            raise ValueError(reason)
        return value

    def save_user(name: str, body: dict[str, Any], *, partial: bool = False):
        """Create or update a user. ``partial``: keep what the body does not mention."""
        cleaned = clean_user_name(name)
        if cleaned is None:
            return _error(400, "invalid user name (use the mailbox name without the domain)")
        name = cleaned
        existing = next((u for u in storage.list_users() if u["name"] == name), None)
        if partial and existing is None:
            return _error(404, f"user {name!r} not found")
        try:
            if "max_size" in body or existing is None or not partial:
                default = int(existing["max_size"]) if existing and partial else config.max_size  # type: ignore[call-overload]
                max_size = parse_size(body.get("max_size", default))
            else:
                max_size = int(existing["max_size"])  # type: ignore[call-overload]
            quality = None
            if "quality" in body:
                current = existing["quality"] if existing and partial else None
                quality = parse_quality(body["quality"], current)  # type: ignore[arg-type]
            reply = parse_reply(body["reply"]) if "reply" in body else None
        except ValueError as exc:
            return _error(400, str(exc))
        created = storage.set_user(name, max_size, quality, origin=request_origin(), reply=reply)
        saved = next(u for u in storage.list_users() if u["name"] == name)
        return jsonify({**user_dict(saved), "created": created}), (201 if created else 200)

    @app.get("/api/replies")
    def list_replies():
        """The latest PDF replies (sent, skipped and failed ones), newest first."""
        box = request.args.get("box", "").lower()
        records = [r for r in (replies.history if replies else ()) if not box or r.box == box]
        return jsonify([r.to_dict() for r in reversed(records)])

    @app.get("/api/users")
    def list_users():
        return jsonify([user_dict(u) for u in storage.list_users()])

    @app.get("/api/users/<name>")
    def get_user(name: str):
        user = next((u for u in storage.list_users() if u["name"] == name.lower()), None)
        if user is None:
            return _error(404, f"user {name.lower()!r} not found")
        return jsonify(user_dict(user))

    @app.post("/api/users")
    def create_user():
        body = _json_body()
        name = body.get("name")
        if not isinstance(name, str):
            return _error(400, "'name' is required")
        return save_user(name, body)

    @app.put("/api/users/<name>")
    def put_user(name: str):
        return save_user(name, _json_body())

    @app.patch("/api/users/<name>")
    def patch_user(name: str):
        return save_user(name, _json_body(), partial=True)

    @app.get("/api/users/<name>/quality")
    def get_user_quality(name: str):
        user = next((u for u in storage.list_users() if u["name"] == name.lower()), None)
        if user is None:
            return _error(404, f"user {name.lower()!r} not found")
        return jsonify(user_dict(user)["quality"])

    @app.route("/api/users/<name>/quality", methods=["PUT", "PATCH"])
    def put_user_quality(name: str):
        """Replace (PUT) or merge (PATCH) the quality settings of an existing user."""
        name = name.lower()
        user = next((u for u in storage.list_users() if u["name"] == name), None)
        if user is None:
            return _error(404, f"user {name!r} not found")
        try:
            current = user["quality"] if request.method == "PATCH" else None
            settings = parse_quality(_json_body(), current)  # type: ignore[arg-type]
        except ValueError as exc:
            return _error(400, str(exc))
        storage.set_user(
            name,
            int(user["max_size"]),
            settings,
            origin=request_origin(),  # type: ignore[call-overload]
        )
        return jsonify(QualitySettings.from_dict(settings).to_dict())

    @app.delete("/api/users/<name>")
    def delete_user(name: str):
        if not storage.delete_user(name.lower()):
            return _error(404, f"user {name!r} not found")
        return jsonify({"name": name.lower(), "deleted": True})

    # ------------------------------------------------------------------ SMTP credentials

    @app.get("/api/auths")
    def list_auths():
        return jsonify(
            {
                "auth_port": config.auth_port,
                "auth_defined": bool(storage.list_auths()),
                "auths": [
                    {"username": a["username"], "created_at": iso(a["created_at"])}  # type: ignore[arg-type]
                    for a in storage.list_auths()
                ],
            }
        )

    def save_auth(username: Any, password: Any):
        if not isinstance(username, str) or not username:
            return _error(400, "'username' is required")
        if not isinstance(password, str) or not password:
            return _error(400, "'password' is required")
        created = storage.set_auth(username, password)
        return jsonify({"username": username, "created": created}), (201 if created else 200)

    @app.post("/api/auths")
    def create_auth():
        body = _json_body()
        return save_auth(body.get("username"), body.get("password"))

    @app.put("/api/auths/<username>")
    def put_auth(username: str):
        return save_auth(username, _json_body().get("password"))

    @app.delete("/api/auths/<username>")
    def delete_auth(username: str):
        if not storage.delete_auth(username):
            return _error(404, f"credentials {username!r} not found")
        return jsonify({"username": username, "deleted": True})

    return app


class WebServer:
    """Run the Flask application in a background thread."""

    def __init__(
        self,
        storage: Storage,
        config: ServerConfig,
        logs: LogBuffer | None = None,
        replies: reply_mod.ReplyService | None = None,
    ) -> None:
        self.config = config
        self.app = create_app(storage, config, logs, replies)
        self._server: BaseWSGIServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._server = make_server(self.config.host, self.config.web_port, self.app, threaded=True)
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="poubelmail-web", daemon=True
        )
        self._thread.start()
        log.info("web UI and API on http://%s:%s", self.config.host, self.config.web_port)

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
