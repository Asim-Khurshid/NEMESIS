"""
NEMESIS-CLI Plugin Registry
============================
A lightweight registry that lets each scanning module describe itself
(name, category, the callable that runs it) instead of `nemesis.py` and
`core/workflow.py` hard-coding knowledge of every module. This doesn't
replace the existing Typer commands - those stay as the user-facing CLI
surface - but it gives:

- `nemesis.py modules` / `dashboard` a single source of truth for "what
  modules exist, and what do they need" instead of hand-maintained lists.
- Third-party or user-written modules a documented extension point:
  decorate a module's entrypoint with `@register_module(...)` and it
  shows up in `list_modules()` without editing core files.

Usage:
    from core.plugins import register_module, PluginCategory

    @register_module(
        name="dirbrute",
        category=PluginCategory.ENUMERATION,
        description="Directory/file brute-forcing via ffuf/gobuster",
        requires_tools=("ffuf", "gobuster"),
    )
    async def run_dirbrute(target: str, **kwargs) -> dict:
        ...
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from core.exceptions import PluginError


class PluginCategory(str, Enum):
    RECON = "recon"
    ENUMERATION = "enumeration"
    VULN_SCAN = "vuln_scan"
    EXPLOIT = "exploit"
    POST_EXPLOIT = "post_exploit"
    REPORTING = "reporting"
    UTILITY = "utility"


@dataclass(frozen=True)
class PluginSpec:
    """Metadata + entrypoint for one registered module."""

    name: str
    category: PluginCategory
    description: str
    entrypoint: Callable[..., Awaitable[Any]]
    requires_tools: tuple[str, ...] = field(default_factory=tuple)
    version: str = "1.0.0"


class PluginRegistry:
    """Process-wide registry of scan modules, keyed by unique name."""

    def __init__(self) -> None:
        self._plugins: dict[str, PluginSpec] = {}

    def register(self, spec: PluginSpec, *, overwrite: bool = False) -> None:
        if not overwrite and spec.name in self._plugins:
            raise PluginError(
                f"Module '{spec.name}' is already registered",
                context={"existing_category": self._plugins[spec.name].category.value},
            )
        self._plugins[spec.name] = spec

    def get(self, name: str) -> PluginSpec:
        try:
            return self._plugins[name]
        except KeyError as exc:
            raise PluginError(f"No module registered as '{name}'", context={"known": self.names()}) from exc

    def names(self) -> list[str]:
        return sorted(self._plugins)

    def list(self, category: PluginCategory | None = None) -> list[PluginSpec]:
        specs = self._plugins.values()
        if category is not None:
            specs = (s for s in specs if s.category == category)
        return sorted(specs, key=lambda s: (s.category.value, s.name))

    def unregister(self, name: str) -> None:
        self._plugins.pop(name, None)

    def clear(self) -> None:
        self._plugins.clear()

    def __contains__(self, name: str) -> bool:
        return name in self._plugins

    def __len__(self) -> int:
        return len(self._plugins)


# Single process-wide registry. Modules register themselves at import time
# via the `register_module` decorator below.
registry = PluginRegistry()


def register_module(
    *,
    name: str,
    category: PluginCategory,
    description: str,
    requires_tools: tuple[str, ...] = (),
    version: str = "1.0.0",
    overwrite: bool = False,
):
    """Decorator that registers an async callable as a discoverable module."""

    def decorator(func: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        spec = PluginSpec(
            name=name,
            category=category,
            description=description,
            entrypoint=func,
            requires_tools=requires_tools,
            version=version,
        )
        registry.register(spec, overwrite=overwrite)
        return func

    return decorator
