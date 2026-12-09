"""Registry of the checks and of the provider profiles, and the plugin loading.

A **check** is a function ``(MailContext) -> iterable of Finding``. A **provider** describes one
receiving service (Gmail, iCloud...): it re-weights the findings of the generic checks and may
add checks of its own. Both can be added from outside poubelmail:

* with the decorators, in any module loaded through ``--quality-plugin my_module``::

      from poubelmail.quality import Provider, Severity, check, register_provider

      @check("my.check", category="content", section="email", description="...")
      def my_check(ctx): ...

      @register_provider
      class Orange(Provider):
          name = "orange"
          domains = ("orange.fr", "wanadoo.fr")

* or with entry points, in the ``poubelmail.quality.checks`` and
  ``poubelmail.quality.providers`` groups of an installed package.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import inspect
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from poubelmail.quality.model import Finding

if TYPE_CHECKING:
    from poubelmail.quality.context import MailContext
    from poubelmail.quality.providers.base import Provider

log = logging.getLogger("poubelmail.quality")

CHECKS_GROUP = "poubelmail.quality.checks"
PROVIDERS_GROUP = "poubelmail.quality.providers"

#: The sections of the checks. ``email``: what the message says and how it is built;
#: ``external``: what a *different* server adds or publishes afterwards (DKIM signature,
#: Received hops, SPF/DMARC/DKIM/MX/PTR records); ``experimental``: heuristics that are
#: not proven, such as the detection of fake (spoofed or phishing) mail.
SECTION_EMAIL = "email"
SECTION_EXTERNAL = "external"
SECTION_EXPERIMENTAL = "experimental"
SECTIONS = (SECTION_EMAIL, SECTION_EXTERNAL, SECTION_EXPERIMENTAL)

SECTION_DESCRIPTIONS = (
    (SECTION_EMAIL, "The message itself: headers, MIME, HTML, text, links, attachments"),
    (SECTION_EXTERNAL, "What another server adds or publishes afterwards: DKIM, Received, DNS"),
    (SECTION_EXPERIMENTAL, "Unproven heuristics, such as the detection of fake mail"),
)

CheckFunction = Callable[["MailContext"], Iterable[Finding] | None]


@dataclass(frozen=True)
class Check:
    """A registered check."""

    id: str
    category: str
    description: str
    func: CheckFunction
    builtin: bool = False
    section: str = SECTION_EMAIL


class Registry:
    """The checks and the providers known to the analysis."""

    def __init__(self) -> None:
        self.checks: dict[str, Check] = {}
        self.providers: dict[str, Provider] = {}

    def add_check(self, new: Check, *, replace: bool = False) -> None:
        if new.id in self.checks and not replace:
            raise ValueError(f"a check called {new.id!r} is already registered")
        self.checks[new.id] = new

    def add_provider(self, provider: Provider, *, replace: bool = False) -> None:
        if not provider.name:
            raise ValueError("a provider needs a name")
        if provider.name in self.providers and not replace:
            raise ValueError(f"a provider called {provider.name!r} is already registered")
        self.providers[provider.name] = provider

    def remove_check(self, check_id: str) -> None:
        self.checks.pop(check_id, None)

    def remove_provider(self, name: str) -> None:
        self.providers.pop(name, None)

    # ------------------------------------------------------------------ plugin loading

    def register_object(self, obj: object) -> None:
        """Register what a plugin exposes: a check, a function made by ``@check``, a provider."""
        from poubelmail.quality.providers.base import Provider

        if isinstance(obj, Check):
            self.add_check(obj, replace=True)
        elif callable(obj) and isinstance(getattr(obj, "quality_check", None), Check):
            self.add_check(obj.quality_check, replace=True)  # type: ignore[attr-defined]
        elif isinstance(obj, Provider):
            self.add_provider(obj, replace=True)
        elif inspect.isclass(obj) and issubclass(obj, Provider):
            self.add_provider(obj(), replace=True)
        # Anything else (a module...) registered itself when it was imported.

    def load_entry_points(self) -> list[str]:
        """Load the plugins declared as entry points. A broken plugin is logged and skipped."""
        loaded: list[str] = []
        for group in (CHECKS_GROUP, PROVIDERS_GROUP):
            for entry in importlib.metadata.entry_points(group=group):
                try:
                    self.register_object(entry.load())
                except Exception as exc:
                    log.warning("quality plugin %s (%s) not loaded: %s", entry.name, group, exc)
                else:
                    loaded.append(entry.name)
        return loaded

    def load_modules(self, names: Iterable[str]) -> None:
        """Import modules that register their checks and providers (``--quality-plugin``)."""
        for name in names:
            importlib.import_module(name)
            log.info("quality plugin module loaded: %s", name)


#: The registry used by default (and by the decorators below).
default_registry = Registry()


def check(
    check_id: str,
    *,
    category: str,
    description: str = "",
    section: str = SECTION_EMAIL,
    registry: Registry | None = None,
) -> Callable[[CheckFunction], CheckFunction]:
    """Register a function as a check.

    The function receives a :class:`~poubelmail.quality.context.MailContext` and returns (or
    yields) :class:`~poubelmail.quality.model.Finding` objects, or nothing when all is well.
    ``section`` is one of :data:`SECTIONS`.
    """
    if section not in SECTIONS:
        raise ValueError(f"section must be one of: {', '.join(SECTIONS)}")

    def decorator(func: CheckFunction) -> CheckFunction:
        new = Check(
            check_id,
            category,
            description or (inspect.getdoc(func) or "").split("\n")[0],
            func,
            builtin=func.__module__.startswith("poubelmail.quality.checks"),
            section=section,
        )
        (registry or default_registry).add_check(new, replace=True)
        func.quality_check = new  # type: ignore[attr-defined]
        return func

    return decorator


def register_provider(obj, *, registry: Registry | None = None):
    """Register a provider (an instance, or a class used as a decorator)."""
    provider = obj() if inspect.isclass(obj) else obj
    (registry or default_registry).add_provider(provider, replace=True)
    return obj


_builtins_loaded = False


def load_builtin_plugins() -> None:
    """Import the built-in checks and providers (once)."""
    global _builtins_loaded
    if _builtins_loaded:
        return
    _builtins_loaded = True
    importlib.import_module("poubelmail.quality.checks")
    importlib.import_module("poubelmail.quality.providers")
