"""Tests for utils/tools.py (external tool detection)."""

import subprocess
from types import SimpleNamespace

import pytest

from utils.tools import (
    TOOLS,
    Tool,
    _go_install_bin,
    check_all_tools,
    check_tool,
    get_tool_path,
    get_tool_version,
    require_tool,
)


@pytest.fixture
def fake_tool():
    return Tool(name="faketool", command="faketool", description="A fake tool", install_apt="apt install faketool")


def test_check_tool_true_when_which_finds_it(monkeypatch, fake_tool):
    monkeypatch.setattr("shutil.which", lambda cmd: "/usr/bin/faketool")
    assert check_tool(fake_tool) is True


def test_check_tool_false_when_missing(monkeypatch, fake_tool):
    monkeypatch.setattr("shutil.which", lambda cmd: None)
    assert check_tool(fake_tool) is False


def test_check_tool_detects_installed_python_distribution(monkeypatch):
    wappalyzer = next(tool for tool in TOOLS if tool.name == "wappalyzer")
    monkeypatch.setattr("shutil.which", lambda cmd: None)
    monkeypatch.setattr("utils.tools.distribution_version", lambda name: "0.3.1")

    assert check_tool(wappalyzer) is True


def test_check_tool_reports_missing_python_distribution(monkeypatch):
    wappalyzer = next(tool for tool in TOOLS if tool.name == "wappalyzer")
    monkeypatch.setattr("shutil.which", lambda cmd: None)

    def missing_distribution(name):
        from importlib.metadata import PackageNotFoundError

        raise PackageNotFoundError(name)

    monkeypatch.setattr("utils.tools.distribution_version", missing_distribution)
    assert check_tool(wappalyzer) is False


def test_get_tool_version_reads_python_distribution(monkeypatch):
    wappalyzer = next(tool for tool in TOOLS if tool.name == "wappalyzer")
    monkeypatch.setattr("utils.tools.distribution_version", lambda name: "0.3.1")

    assert get_tool_version(wappalyzer) == "0.3.1"


def test_get_tool_version_parses_first_line(monkeypatch, fake_tool):
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(stdout="faketool v1.2.3\nextra line", stderr=""),
    )
    assert get_tool_version(fake_tool) == "faketool v1.2.3"


def test_get_tool_version_falls_back_to_stderr(monkeypatch, fake_tool):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(stdout="", stderr="v9.9.9"))
    assert get_tool_version(fake_tool) == "v9.9.9"


def test_get_tool_version_returns_none_on_timeout(monkeypatch, fake_tool):
    def raise_timeout(*a, **k):
        raise subprocess.TimeoutExpired(cmd="faketool", timeout=5)

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    assert get_tool_version(fake_tool) is None


def test_get_tool_version_truncates_long_output(monkeypatch, fake_tool):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(stdout="x" * 100, stderr=""))
    version = get_tool_version(fake_tool)
    assert version is not None and len(version) == 50


def test_check_all_tools_reports_every_registered_tool(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda cmd: None)
    results = check_all_tools()
    assert set(results.keys()) == {t.name for t in TOOLS}
    assert all(info["installed"] is False and info["version"] is None for info in results.values())


def test_require_tool_unknown_name_returns_false(capsys):
    assert require_tool("definitely-not-a-real-tool") is False


def test_require_tool_missing_returns_false(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda cmd: None)
    assert require_tool(TOOLS[0].name) is False


def test_require_tool_present_returns_true(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda cmd: "/usr/bin/" + TOOLS[0].command)
    assert require_tool(TOOLS[0].name) is True


def test_get_tool_path_delegates_to_which(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda cmd: f"/usr/bin/{cmd}")
    assert get_tool_path("nmap") == "/usr/bin/nmap"


def test_get_tool_path_finds_go_installed_binary(monkeypatch, tmp_path):
    binary = tmp_path / "subfinder"
    monkeypatch.setattr("utils.tools._go_install_bin", lambda: tmp_path)
    monkeypatch.setattr(
        "shutil.which",
        lambda command: str(binary) if command == str(binary) else None,
    )

    assert get_tool_path("subfinder") == str(binary)


@pytest.mark.parametrize(
    "use_gobin",
    [
        True,
        False,
    ],
)
def test_go_install_bin_uses_configured_location(monkeypatch, tmp_path, use_gobin):
    _go_install_bin.cache_clear()
    gobin = tmp_path / "gobin"
    gopath = tmp_path / "gopath"
    go_env_output = f"{gobin if use_gobin else ''}\n{gopath}\n"
    expected = gobin if use_gobin else gopath / "bin"
    monkeypatch.setattr("shutil.which", lambda command: str(tmp_path / "go.exe"))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(stdout=go_env_output),
    )

    assert _go_install_bin() == expected
    _go_install_bin.cache_clear()
