"""Offline review of authentication declarations in local OpenAPI/Swagger JSON."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
_MAX_SPEC_BYTES = 5 * 1024 * 1024


@dataclass(frozen=True)
class OperationAuthReview:
    """Authentication declaration status for one documented operation."""

    method: str
    path: str
    status: str


def audit_openapi_file(spec_path: str | Path) -> list[OperationAuthReview]:
    """Review a local JSON OpenAPI/Swagger spec without making network requests."""
    path = Path(spec_path).expanduser().resolve(strict=True)
    if not path.is_file():
        raise ValueError(f"OpenAPI audit path must be a JSON file: {path}")
    if path.stat().st_size > _MAX_SPEC_BYTES:
        raise ValueError(f"OpenAPI JSON file exceeds the {_MAX_SPEC_BYTES}-byte size limit.")

    try:
        document: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read a valid UTF-8 JSON OpenAPI file: {exc}") from exc

    if not isinstance(document, dict) or not (
        isinstance(document.get("openapi"), str) or isinstance(document.get("swagger"), str)
    ):
        raise ValueError("The JSON document does not identify itself as an OpenAPI or Swagger specification.")

    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise ValueError("The OpenAPI document has no valid 'paths' object.")

    global_security_defined = "security" in document
    global_security = document.get("security")
    if global_security_defined and not isinstance(global_security, list):
        raise ValueError("The OpenAPI document's global 'security' value must be an array.")

    reviews: list[OperationAuthReview] = []
    for api_path, path_item in paths.items():
        if not isinstance(api_path, str) or not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            normalized_method = method.lower()
            if normalized_method not in _HTTP_METHODS or not isinstance(operation, dict):
                continue

            if "security" in operation:
                operation_security = operation["security"]
                if not isinstance(operation_security, list):
                    raise ValueError(f"Invalid operation security declaration for {method.upper()} {api_path}.")
                status = "no auth declared" if not operation_security else "security declared"
            elif global_security_defined:
                status = "no auth declared" if not global_security else "security inherited"
            else:
                status = "no auth declared"

            reviews.append(OperationAuthReview(method=normalized_method.upper(), path=api_path, status=status))

    return reviews
