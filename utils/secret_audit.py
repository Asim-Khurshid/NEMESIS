"""Local-only secret pattern audit for source files."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_FILES = 10_000
_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist"}
_TEXT_SUFFIXES = {
    ".cfg",
    ".conf",
    ".env",
    ".go",
    ".html",
    ".ini",
    ".java",
    ".js",
    ".json",
    ".jsx",
    ".md",
    ".php",
    ".properties",
    ".py",
    ".rb",
    ".sh",
    ".sql",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
}
_PLACEHOLDERS = {"", "changeme", "change-me", "example", "placeholder", "redacted", "test", "dummy"}

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "Hardcoded password",
        re.compile(r"""(?i)\b(?:password|passwd|pwd)\s*[:=]\s*(['"])(?P<value>[^'"]{8,})\1"""),
    ),
    (
        "Hardcoded API secret",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*(['"])(?P<value>[^'"]{12,})\1"""
        ),
    ),
)
_BARE_ENV_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Hardcoded password", re.compile(r"(?i)^\s*(?:password|passwd|pwd)\s*=\s*(?P<value>[^\s#]{8,})")),
    (
        "Hardcoded API secret",
        re.compile(
            r"(?i)^\s*(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*=\s*(?P<value>[^\s#]{12,})"
        ),
    ),
)


@dataclass(frozen=True)
class SecretMatch:
    """A redacted secret-pattern match; the matched value is never retained."""

    path: str
    line: int
    kind: str


def _is_placeholder(value: str) -> bool:
    normalized = value.strip().lower()
    return normalized in _PLACEHOLDERS or any(
        marker in normalized for marker in ("your_", "your-", "example", "placeholder", "replace_me")
    )


def _scan_line(line: str, *, env_file: bool = False) -> list[str]:
    matches = []
    patterns = _PATTERNS + (_BARE_ENV_PATTERNS if env_file else ())
    for kind, pattern in patterns:
        match = pattern.search(line)
        if not match:
            continue
        value = match.groupdict().get("value")
        if value is not None and _is_placeholder(value):
            continue
        matches.append(kind)
    return matches


def scan_local_secrets(root: str | Path) -> list[SecretMatch]:
    """Scan supported source/config files under a local directory.

    Only match type, relative path, and line number are returned; secret values
    are not copied into results, logs, or reports.
    """
    root_path = Path(root).expanduser().resolve(strict=True)
    if not root_path.is_dir():
        raise ValueError(f"Secret audit path must be a directory: {root_path}")

    def raise_walk_error(error: OSError) -> None:
        raise error

    findings: list[SecretMatch] = []
    visited = 0
    for current, dirs, filenames in os.walk(root_path, followlinks=False, onerror=raise_walk_error):
        dirs[:] = sorted(name for name in dirs if name not in _SKIP_DIRS)
        for filename in sorted(filenames):
            file_path = Path(current) / filename
            if file_path.suffix.lower() not in _TEXT_SUFFIXES and filename not in {".env", "Dockerfile"}:
                continue
            if file_path.is_symlink():
                continue
            visited += 1
            if visited > _MAX_FILES:
                raise ValueError(f"Secret audit stopped after {_MAX_FILES} files; narrow the selected directory.")
            if file_path.stat().st_size > _MAX_FILE_BYTES:
                raise ValueError(f"Source file exceeds the {_MAX_FILE_BYTES}-byte limit: {file_path}")
            try:
                contents = file_path.read_text(encoding="utf-8")
            except (OSError, UnicodeError) as exc:
                raise ValueError(f"Unable to read local source file {file_path}: {exc}") from exc

            relative_path = file_path.relative_to(root_path).as_posix()
            for line_number, line in enumerate(contents.splitlines(), start=1):
                for kind in _scan_line(line, env_file=file_path.name == ".env"):
                    findings.append(SecretMatch(path=relative_path, line=line_number, kind=kind))

    return findings
