"""
NEMESIS-CLI Exception Hierarchy
================================
A typed error hierarchy so callers can catch the right failure class
instead of a bare `except Exception`. Every exception carries an optional
`context` dict so logs/reports can show *what* was being done when the
error happened, without callers having to re-wrap messages by hand.
"""

from __future__ import annotations

from typing import Any


class NemesisError(Exception):
    """Base class for all NEMESIS-CLI errors."""

    def __init__(self, message: str, *, context: dict[str, Any] | None = None):
        super().__init__(message)
        self.message = message
        self.context = context or {}

    def __str__(self) -> str:  # pragma: no cover - trivial
        if not self.context:
            return self.message
        extra = ", ".join(f"{k}={v!r}" for k, v in self.context.items())
        return f"{self.message} ({extra})"


class ConfigError(NemesisError):
    """Raised when `nemesis.toml` / environment configuration is invalid."""


class TargetValidationError(NemesisError):
    """Raised when a scan target fails authorization/validation checks."""


class ToolNotFoundError(NemesisError):
    """Raised when an external binary (nuclei, ffuf, gobuster, ...) is missing."""

    def __init__(self, tool: str, *, install_hint: str | None = None):
        context = {"tool": tool}
        if install_hint:
            context["install_hint"] = install_hint
        super().__init__(f"Required external tool not found: {tool}", context=context)
        self.tool = tool
        self.install_hint = install_hint


class ScanError(NemesisError):
    """Raised when a scanning module fails in a way the caller should see."""


class ScanTimeoutError(ScanError):
    """Raised when a scan phase exceeds its allotted time budget."""


class WorkflowError(NemesisError):
    """Raised when workflow orchestration cannot proceed (bad phase, DB error, ...)."""


class PhaseExecutionError(WorkflowError):
    """Raised when a single workflow phase fails; wraps the original exception."""

    def __init__(self, phase_name: str, original: BaseException):
        super().__init__(
            f"Phase '{phase_name}' failed: {original}",
            context={"phase": phase_name, "original_type": type(original).__name__},
        )
        self.phase_name = phase_name
        self.original = original


class AIEngineError(NemesisError):
    """Raised when the AI provider errors out or is misconfigured."""


class ReportGenerationError(NemesisError):
    """Raised when report rendering/export fails."""


class PluginError(NemesisError):
    """Raised by the plugin registry for duplicate/missing/invalid modules."""


class CircuitOpenError(NemesisError):
    """Raised by `utils.resilience.CircuitBreaker` when calls are being short-circuited."""

    def __init__(self, name: str, *, retry_after: float):
        super().__init__(
            f"Circuit '{name}' is open; failing fast",
            context={"circuit": name, "retry_after_s": round(retry_after, 2)},
        )
        self.name = name
        self.retry_after = retry_after
