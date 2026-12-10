"""Smoke test of the Docker image started by the ``docker-image`` job.

The container publishes the SMTP port (9025), the authenticated SMTP port (9026), the two
failure ports (9027, 9028) and the web port (9080) on localhost. Standard library only: the CI
machine does not install the project for this.
"""

import json
import smtplib
import urllib.request
from email.message import EmailMessage

HOST = "127.0.0.1"
API = f"http://{HOST}:9080"


def api(path: str, method: str = "GET", body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        API + path, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def make_message(subject: str) -> EmailMessage:
    message = EmailMessage()
    message["From"] = "ci@example.org"
    message["To"] = "alice@example.com"
    message["Subject"] = subject
    message.set_content("sent by the CI")
    return message


def refused_with(port: int) -> int | None:
    """The code of the 421 that refuses the connection on ``port`` (None if it was accepted)."""
    try:
        smtplib.SMTP(HOST, port, timeout=10).close()
    except smtplib.SMTPConnectError as exc:
        return exc.smtp_code
    return None


def main() -> None:
    with smtplib.SMTP(HOST, 9025, timeout=10) as smtp:
        smtp.send_message(make_message("Smoke test"))

    messages = api("/api/alice")
    subjects = [item["subject"] for item in messages["messages"]]
    assert subjects == ["Smoke test"], subjects
    print("mail stored and readable through the API")

    # 9026 (authenticated port) refuses every connection while no credential is defined...
    code = refused_with(9026)
    assert code == 421, f"port 9026 should refuse the connection with 421, got {code}"
    print("port 9026 without credentials: SMTPConnectError, as expected")

    # ...then it opens and requires the login once a credential exists.
    api("/api/auths/ci", method="PUT", body={"password": "secret"})
    with smtplib.SMTP(HOST, 9026, timeout=10) as smtp:
        code = None
        try:
            smtp.send_message(make_message("Anonymous"))
        except smtplib.SMTPSenderRefused as exc:
            code = exc.smtp_code
        assert code == 530, f"port 9026 should refuse anonymous mail with 530, got {code}"
    with smtplib.SMTP(HOST, 9026, timeout=10) as smtp:
        smtp.login("ci", "secret")
        smtp.send_message(make_message("Authenticated"))
    subjects = [item["subject"] for item in api("/api/alice")["messages"]]
    assert "Authenticated" in subjects, subjects
    assert "Anonymous" not in subjects, subjects
    print("port 9026 with credentials: login required, authenticated mail stored")

    api("/api/auths/ci", method="DELETE")
    code = refused_with(9026)
    assert code == 421, f"port 9026 should be closed again, got {code}"
    print("port 9026 closed again once the credential is deleted")

    code = refused_with(9027)
    assert code == 421, f"port 9027 should refuse the connection with 421, got {code}"
    print("port 9027: SMTPConnectError, as expected")

    code = None
    with smtplib.SMTP(HOST, 9028, timeout=10) as smtp:
        try:
            smtp.ehlo_or_helo_if_needed()
        except smtplib.SMTPHeloError as exc:
            code = exc.smtp_code
    assert code == 550, f"port 9028 should refuse EHLO and HELO with 550, got {code}"
    print("port 9028: SMTPHeloError, as expected")

    logs = api("/api/logs?level=warning")["entries"]
    assert any("simulated noconnect" in entry["message"] for entry in logs), logs
    assert any("simulated heloerror" in entry["message"] for entry in logs), logs
    assert any("no credential is defined" in entry["message"] for entry in logs), logs
    print("simulated failures are in the logs")


if __name__ == "__main__":
    main()
