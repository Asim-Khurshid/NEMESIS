"""Tests for passive recon, DB auto-migration and `report --prioritize` helpers."""

import sqlite3
from types import SimpleNamespace

import httpx
import pytest
import respx

from core.exceptions import ScanError
from core.workflow import WorkflowManager
from models.finding import Severity
from models.target import ReconResult, Target
from modules import recon
from utils.config import NemesisConfig


@pytest.mark.asyncio
@respx.mock
async def test_passive_recon_collects_certificates_and_dns(monkeypatch):
    respx.get("https://crt.sh/").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"name_value": "example.com\nwww.example.com\n*.example.com", "issuer_name": "CA1"},
                {"name_value": "evil.com", "issuer_name": "CA1"},  # unrelated domain is dropped
            ],
        )
    )

    async def fake_resolve(domain):
        return {"A": ["93.184.216.34"], "AAAA": []}

    monkeypatch.setattr(recon, "_resolve", fake_resolve)

    result = await recon.passive_recon("https://Example.com/path")
    assert result["dns_records"]["A"] == ["93.184.216.34"]
    assert result["osint"] == ["example.com", "www.example.com"]
    assert all(c["issuer"] == "CA1" for c in result["certificates"])


@pytest.mark.asyncio
@respx.mock
async def test_passive_recon_degrades_gracefully_when_crtsh_down(monkeypatch):
    respx.get("https://crt.sh/").mock(side_effect=httpx.ConnectError("boom"))

    async def fake_resolve(domain):
        return {"A": [], "AAAA": []}

    monkeypatch.setattr(recon, "_resolve", fake_resolve)
    result = await recon.passive_recon("example.com")
    assert result["certificates"] == [] and result["osint"] == []


@pytest.mark.asyncio
async def test_old_database_is_migrated_with_cvss_and_confidence_columns(tmp_path):
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT, title TEXT, description TEXT, "
        "severity TEXT, status TEXT, affected_asset TEXT, category TEXT, cve_id TEXT, "
        "remediation TEXT, evidence_json TEXT, detected_at TEXT)"
    )
    conn.commit()
    conn.close()

    manager = WorkflowManager(NemesisConfig(database_path=str(db)))
    await manager.get_findings("any-run")  # triggers _ensure_schema + migration
    await manager.get_findings("any-run")  # idempotent second call

    with sqlite3.connect(db) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
        versions = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
    assert {"cvss_vector", "cvss_score", "confidence"} <= cols
    # Migrations 4-9 add the rest of the Finding model (cwe_id, impact,
    # likelihood, risk_rating, evidence_snippets, references) that used to
    # be silently dropped on every save/reload - see FindingDB.
    assert {
        "cwe_id",
        "impact",
        "likelihood",
        "risk_rating",
        "evidence_snippets_json",
        "references_json",
    } <= cols
    assert versions == [(1,), (2,), (3,), (4,), (5,), (6,), (7,), (8,), (9,)]


def test_findings_from_db_handles_unknown_severity():
    from nemesis import _findings_from_db

    rows = [
        SimpleNamespace(
            title="A",
            description="d",
            severity="high",
            affected_asset="x",
            category="Web",
            cve_id=None,
            remediation=None,
        ),
        SimpleNamespace(
            title="B",
            description="d",
            severity="weird",
            affected_asset="y",
            category="Web",
            cve_id=None,
            remediation=None,
        ),
    ]
    findings = _findings_from_db(rows)
    assert [f.severity for f in findings] == [Severity.HIGH, Severity.INFO]


# ---------------------------------------------------------------------------
# Round 6: resilience wiring (circuit breaker + rate limiter) in the
# automated vuln_scan phase, and typed-exception retrofit.
# ---------------------------------------------------------------------------


def _recon_result_with(urls: list[str]) -> ReconResult:
    from models.target import HttpService

    return ReconResult(
        target=Target(identifier="example.com"),
        http_services=[HttpService(url=u, status_code=200) for u in urls],
    )


@pytest.mark.asyncio
@respx.mock
async def test_vuln_phase_skips_host_after_circuit_opens(tmp_path, monkeypatch):
    """A host that fails repeatedly should trip the breaker and get skipped
    for the rest of the phase instead of being retried on every URL."""
    config = NemesisConfig(database_path=str(tmp_path / "wf.db"))
    config.scanner.vuln_scan_circuit_failure_threshold = 2
    config.scanner.vuln_scan_rate_limit = 1000  # don't let throttling slow the test
    manager = WorkflowManager(config)

    run = await manager.create_run("example.com", "full")

    # Two URLs on the SAME unreachable host, plus one reachable URL.
    recon = _recon_result_with(["http://dead.example.com/", "http://dead.example.com/admin", "http://ok.example.com/"])
    await manager._store_recon_results(run.id, recon)

    dead_route = respx.get(url__regex=r"http://dead\.example\.com.*").mock(side_effect=httpx.ConnectError("refused"))
    respx.get("http://ok.example.com/").mock(return_value=httpx.Response(200, headers={}))

    await manager._run_vuln_phase(run)

    # The breaker opens after the 1st failure (threshold=2 means it opens on
    # the 2nd), so the reachability probe is attempted for both dead URLs,
    # but scan_web_vulnerabilities() itself is only ever reached for the
    # healthy host - i.e. the call count for the dead host never exceeds
    # a handful of probe attempts, it isn't retried indefinitely.
    assert dead_route.call_count <= 2


@pytest.mark.asyncio
async def test_recon_phase_raises_typed_scan_error_on_recon_errors(tmp_path, monkeypatch):
    config = NemesisConfig(database_path=str(tmp_path / "wf2.db"))
    manager = WorkflowManager(config)
    run = await manager.create_run("example.com", "full")

    async def broken_recon(*args, **kwargs):
        result = ReconResult(target=Target(identifier="example.com"))
        result.errors.append("port scan failed: network unreachable")
        return result

    monkeypatch.setattr(manager.recon_engine, "run_recon", broken_recon)

    with pytest.raises(ScanError) as excinfo:
        await manager._run_recon_phase(run)
    assert excinfo.value.context["target"] == "example.com"


@pytest.mark.asyncio
async def test_execute_workflow_stores_original_error_message_on_phase_failure(tmp_path, monkeypatch):
    """Even though failures are now logged via a typed PhaseExecutionError,
    the run's stored/displayed error text stays the original, human-facing
    message - not a re-wrapped "Phase 'x' failed: ..." string."""
    config = NemesisConfig(database_path=str(tmp_path / "wf3.db"))
    manager = WorkflowManager(config)

    async def failing_recon_phase(_run, **_kwargs):
        raise ValueError("boom: specific reason")

    monkeypatch.setattr(manager, "_run_recon_phase", failing_recon_phase)

    run = await manager.create_run("example.com", "recon-only")
    result = await manager.execute_workflow(run)

    assert result.phases["recon"].error == "boom: specific reason"
