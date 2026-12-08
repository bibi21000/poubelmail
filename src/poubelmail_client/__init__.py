"""poubelmail_client: a small, dependency-free client for the poubelmail REST API.

Example::

    from poubelmail_client import PoubelmailClient

    client = PoubelmailClient("http://127.0.0.1:9080")
    # ... your application sends a mail to alice@example.com through localhost:9025 ...
    (message,) = client.wait_for_messages("alice", subject="Welcome", timeout=5)
    print(message.text)
"""

from poubelmail_client.client import (
    Attachment,
    Box,
    LogEntry,
    Mailbox,
    Message,
    MessageSummary,
    NotFoundError,
    PoubelmailClient,
    PoubelmailError,
    WaitTimeoutError,
)
from poubelmail_client.quality import (
    QualityCard,
    QualityFinding,
    QualityRecommendation,
    QualityReport,
)

__version__ = "0.1.0"

__all__ = [
    "Attachment",
    "Box",
    "LogEntry",
    "Mailbox",
    "Message",
    "MessageSummary",
    "NotFoundError",
    "PoubelmailClient",
    "PoubelmailError",
    "QualityCard",
    "QualityFinding",
    "QualityRecommendation",
    "QualityReport",
    "WaitTimeoutError",
]
