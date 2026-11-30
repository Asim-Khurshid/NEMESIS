"""Tests for Nuclei subprocess output and error handling."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from modules import nuclei


@pytest.mark.asyncio
async def test_run_nuclei_uses_temporary_output_and_copies_results(tmp_path, monkeypatch):
    monkeypatch.setattr(nuclei, "is_nuclei_installed", lambda: True)
    log_info = Mock()
    monkeypatch.setattr(nuclei.logger, "info", log_info)
    output_file = tmp_path / "findings.jsonl"
    temporary_outputs = []
    output_line = json.dumps(
        {
            "template-id": "test-template",
            "info": {
                "name": "Test issue",
                "severity": "high",
                "classification": {"cve-id": ["CVE-2026-0001"], "cvss-score": 8.1},
            },
            "host": "https://example.com",
            "matched-at": "https://example.com/path",
        }
    )

    async def create_process(*command, **kwargs):
        output_path = Path(command[command.index("-o") + 1])
        temporary_outputs.append(output_path)
        output_path.write_text(output_line + "\n", encoding="utf-8")
        return SimpleNamespace(
            communicate=AsyncMock(return_value=(b"", b"")),
            returncode=0,
        )

    monkeypatch.setattr(nuclei.asyncio, "create_subprocess_exec", create_process)
    results = await nuclei.run_nuclei(
        "https://example.com",
        output_file=str(output_file),
    )

    assert len(results) == 1
    assert results[0].cve_id == "CVE-2026-0001"
    assert results[0].cvss_score == 8.1
    assert output_file.read_text(encoding="utf-8") == output_line + "\n"
    assert temporary_outputs and not temporary_outputs[0].exists()
    assert log_info.call_args.args[0].startswith("Nuclei diagnostics:")
    assert log_info.call_args.args[1:3] == (1, 1)
    assert log_info.call_args.args[6:] == ("critical,high,medium", 1000, 150, 100, 0, 0, 2, "fast")


@pytest.mark.asyncio
async def test_run_nuclei_raises_on_nonzero_process_exit(monkeypatch):
    monkeypatch.setattr(nuclei, "is_nuclei_installed", lambda: True)

    async def create_process(*command, **kwargs):
        return SimpleNamespace(
            communicate=AsyncMock(return_value=(b"", b"template load failed")),
            returncode=2,
        )

    monkeypatch.setattr(nuclei.asyncio, "create_subprocess_exec", create_process)

    with pytest.raises(RuntimeError, match="template load failed"):
        await nuclei.run_nuclei("https://example.com")


@pytest.mark.asyncio
async def test_run_nuclei_raises_if_binary_is_missing(monkeypatch):
    monkeypatch.setattr(nuclei, "is_nuclei_installed", lambda: False)

    with pytest.raises(FileNotFoundError, match="Nuclei is not installed"):
        await nuclei.run_nuclei("https://example.com")


def _capture_cmd(monkeypatch):
    monkeypatch.setattr(nuclei, "is_nuclei_installed", lambda: True)
    captured = {}

    async def create_process(*command, **kwargs):
        captured["cmd"] = list(command)
        return SimpleNamespace(communicate=AsyncMock(return_value=(b"", b"")), returncode=0)

    monkeypatch.setattr(nuclei.asyncio, "create_subprocess_exec", create_process)
    return captured


@pytest.mark.asyncio
async def test_fast_profile_is_default_and_trims_work(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    await nuclei.run_nuclei(["https://a.test", "https://a.test", "https://b.test"])
    cmd = captured["cmd"]
    for flag in ("-duc", "-ni", "-as"):
        assert (flag in cmd) == (flag != "-as")
    assert cmd[cmd.index("-type") + 1] == "http,ssl"
    assert cmd[cmd.index("-retries") + 1] == "0"
    assert cmd[cmd.index("-c") + 1] == "150" and cmd[cmd.index("-bs") + 1] == "100"
    assert cmd[cmd.index("-exclude-tags") + 1] == "dos,fuzz"
    assert "-list" in cmd  # deduplicated targets still go through one process


@pytest.mark.asyncio
async def test_turbo_adds_automatic_scan_unless_filters_given(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    await nuclei.run_nuclei("https://a.test", profile="turbo")
    assert "-as" in captured["cmd"]
    await nuclei.run_nuclei("https://a.test", profile="turbo", tags=["cve"])
    assert "-as" not in captured["cmd"]


@pytest.mark.asyncio
async def test_full_profile_keeps_interactsh_and_all_protocols(monkeypatch):
    captured = _capture_cmd(monkeypatch)
    await nuclei.run_nuclei("https://a.test", profile="full")
    cmd = captured["cmd"]
    assert "-ni" not in cmd and "-type" not in cmd and "-exclude-tags" not in cmd
    assert "-duc" in cmd


@pytest.mark.asyncio
async def test_unknown_profile_rejected(monkeypatch):
    _capture_cmd(monkeypatch)
    with pytest.raises(ValueError, match="unknown nuclei profile"):
        await nuclei.run_nuclei("https://a.test", profile="bogus")
