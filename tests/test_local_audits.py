"""Tests for local-only secret and OpenAPI specification audits."""

import json

import pytest
from typer.testing import CliRunner

from nemesis import app
from utils.openapi_audit import audit_openapi_file
from utils.secret_audit import scan_local_secrets


def test_secret_audit_reports_match_locations_without_values(tmp_path):
    source = tmp_path / "app.py"
    source.write_text(
        'aws = "AKIA1234567890ABCDEF"\n' 'password = "local-db-credential-9281"\n' 'password = "your_password_here"\n',
        encoding="utf-8",
    )

    findings = scan_local_secrets(tmp_path)

    assert [(item.kind, item.line) for item in findings] == [
        ("AWS access key", 1),
        ("Hardcoded password", 2),
    ]
    assert all(not hasattr(item, "value") for item in findings)


def test_secret_audit_skips_generated_dependency_directories(tmp_path):
    generated = tmp_path / ".venv"
    generated.mkdir()
    (generated / "settings.py").write_text('password = "local-db-credential-9281"', encoding="utf-8")

    assert scan_local_secrets(tmp_path) == []


def test_secret_audit_detects_unquoted_env_values_without_returning_them(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("PASSWORD=database-user-secret-9281\n", encoding="utf-8")

    findings = scan_local_secrets(tmp_path)

    assert [(item.kind, item.line) for item in findings] == [("Hardcoded password", 1)]
    assert "database-user-secret-9281" not in repr(findings)


def test_openapi_audit_reports_missing_or_empty_security_declarations(tmp_path):
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "security": [{"bearerAuth": []}],
                "paths": {
                    "/inherited": {"get": {}},
                    "/public": {"get": {"security": []}},
                    "/protected": {"post": {"security": [{"bearerAuth": []}]}},
                },
            }
        ),
        encoding="utf-8",
    )

    reviews = audit_openapi_file(spec_path)

    assert [(item.method, item.path, item.status) for item in reviews] == [
        ("GET", "/inherited", "security inherited"),
        ("GET", "/public", "no auth declared"),
        ("POST", "/protected", "security declared"),
    ]


def test_openapi_audit_requires_identifiable_json_spec(tmp_path):
    spec_path = tmp_path / "invalid.json"
    spec_path.write_text('{"paths": {}}', encoding="utf-8")

    with pytest.raises(ValueError, match="does not identify itself"):
        audit_openapi_file(spec_path)


def test_secrets_audit_cli_never_prints_secret_values(tmp_path):
    secret_value = "AKIA1234567890ABCDEF"
    (tmp_path / "settings.py").write_text(f'aws = "{secret_value}"', encoding="utf-8")

    result = CliRunner().invoke(app, ["secrets-audit", str(tmp_path)])

    assert result.exit_code == 0
    assert "AWS access key" in result.output
    assert secret_value not in result.output


def test_api_spec_audit_cli_does_not_probe_operations(tmp_path):
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(
        json.dumps({"openapi": "3.0.0", "paths": {"/users": {"get": {}}}}),
        encoding="utf-8",
    )

    result = CliRunner().invoke(app, ["api-spec-audit", str(spec_path)])

    assert result.exit_code == 0
    assert "GET" in result.output
    assert "/users" in result.output
    assert "spec-only observation" in result.output
