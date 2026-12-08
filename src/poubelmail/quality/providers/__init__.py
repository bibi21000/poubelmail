"""Built-in provider profiles. Importing this package registers all of them."""

from poubelmail.quality.providers import gmail, icloud, outlook, yahoo  # noqa: F401
from poubelmail.quality.providers.base import Provider

__all__ = ["Provider"]
