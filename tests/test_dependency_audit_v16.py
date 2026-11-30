"""Dependency-free tests of the offline dependency audit."""
from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'check_dependencies.py'
spec = importlib.util.spec_from_file_location('dependency_audit_v16', SCRIPT)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_requirements_parse_comments_and_extras(tmp_path):
    path = tmp_path / 'requirements.txt'
    path.write_text('# comment\npytest>=7,<10 # trailing\nuvicorn[standard]>=0.29\n')
    assert module.read_requirements(path) == [('pytest', '>=7,<10'), ('uvicorn', '>=0.29')]


def test_rejects_pip_directives(tmp_path):
    path = tmp_path / 'requirements.txt'
    path.write_text('-r other.txt\n')
    try:
        module.read_requirements(path)
    except ValueError:
        pass
    else:
        raise AssertionError('Expected unsafe directive rejection')


def test_missing_package_is_reported(tmp_path):
    path = tmp_path / 'requirements.txt'
    path.write_text('nemesis-impossible-distribution-9e8f7a>=1\n')
    total, issues = module.audit(path)
    assert total == 1
    assert len(issues) == 1 and 'MISSING' in issues[0]


def test_installed_package_version(tmp_path):
    path = tmp_path / 'requirements.txt'
    path.write_text('pytest>=1\n')
    total, issues = module.audit(path)
    assert total == 1 and not issues


def test_invalid_requirement_rejected(tmp_path):
    path = tmp_path / 'requirements.txt'
    path.write_text('pytest; python_version > "3"\n')
    try:
        module.read_requirements(path)
    except ValueError:
        pass
    else:
        raise AssertionError('Expected invalid requirement rejection')
