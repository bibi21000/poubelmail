"""Built-in checks. Importing this package registers all of them."""

from poubelmail.quality.checks import (  # noqa: F401
    attachments,
    auth,
    auth_dns,
    content,
    dkim_decrypt,
    experimental,
    headers,
    html,
    mime,
    spelling,
    unsubscribe,
)
