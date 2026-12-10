"""Smoke test of the Docker image started by the ``docker-image`` job.

The container publishes the SMTP ports (9025, 9026), the two failure ports (9027, 9028) and the web port
(9080) on localhost. Standard library only: the CI machine does not install the project for this.
"""

import json
import smtplib
import urllib.request
from email.message import EmailMessage

HOST = "127.0.0.1"
API = f"http://{HOST}:9080"


def api(path: str):
    with urllib.request.urlopen(API + path, timeout=10) as response:
        return json.load(response)


def main() -> None:
    message = EmailMessage()
    message["From"] = "ci@example.org"
    message["To"] = "alice@example.com"
    message["Subject"] = "Smoke test"
    message.set_content("sent by the CI")
    with smtplib.SMTP(HOST, 9025, timeout=10) as smtp:
        smtp.send_message(message)

    messages = api("/api/alice")
    subjects = [item["subject"] for item in messages["messages"]]
    assert subjects == ["Smoke test"], subjects
    print("mail stored and readable through the API")

    # 9026 refuse tout tant qu'aucun identifiant n'existe
    try:
        smtplib.SMTP(HOST, 9026, timeout=10)
    except smtplib.SMTPConnectError as e:
        assert e.smtp_code == 421
    else:
        raise SystemExit("9026 should refuse without credentials")

    # après la création d'un identifiant, il s'ouvre et exige le login
    client.set_auth("ci", "secret")          # ou PUT /api/auths/ci {"password": "secret"}
    with smtplib.SMTP(HOST, 9026, timeout=10) as smtp:
        smtp.login("ci", "secret")
        smtp.send_message(msg)

    code = None
    try:
        smtplib.SMTP(HOST, 9027, timeout=10)
    except smtplib.SMTPConnectError as exc:
        code = exc.smtp_code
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
    print("simulated failures are in the logs")


if __name__ == "__main__":
    main()
