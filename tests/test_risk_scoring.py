"""Tests for core.risk_scoring."""

from core.risk_scoring import apply_risk_score, compute_risk_score, score_findings
from models.finding import Finding, Severity


def _finding(**overrides) -> Finding:
    defaults = dict(
        title="Test finding",
        description="desc",
        severity=Severity.MEDIUM,
        affected_asset="example.com",
        category="General",
    )
    defaults.update(overrides)
    return Finding(**defaults)


def test_critical_scores_higher_than_low():
    critical = compute_risk_score(_finding(severity=Severity.CRITICAL))
    low = compute_risk_score(_finding(severity=Severity.LOW))
    assert critical.score > low.score
    assert critical.rating == "Critical"
    assert low.rating == "Low"


def test_score_is_bounded_0_to_10():
    for severity in Severity:
        result = compute_risk_score(_finding(severity=severity, cve_id="CVE-2024-0001", category="cve"))
        assert 0.0 <= result.score <= 10.0


def test_confidence_scales_score_down():
    full_confidence = compute_risk_score(_finding(severity=Severity.HIGH, confidence=1.0))
    half_confidence = compute_risk_score(_finding(severity=Severity.HIGH, confidence=0.5))
    assert half_confidence.score < full_confidence.score


def test_cve_boosts_score():
    without_cve = compute_risk_score(_finding(severity=Severity.MEDIUM))
    with_cve = compute_risk_score(_finding(severity=Severity.MEDIUM, cve_id="CVE-2024-1234"))
    assert with_cve.score > without_cve.score
    assert "CVE" in with_cve.rationale


def test_apply_risk_score_writes_rating_onto_finding():
    finding = _finding(severity=Severity.HIGH)
    assert finding.risk_rating is None
    returned = apply_risk_score(finding)
    assert returned is finding
    assert finding.risk_rating is not None
    assert "High" in finding.risk_rating or "Critical" in finding.risk_rating


def test_score_findings_sorts_highest_first():
    findings = [
        _finding(title="low", severity=Severity.LOW),
        _finding(title="critical", severity=Severity.CRITICAL),
        _finding(title="medium", severity=Severity.MEDIUM),
    ]
    ranked = score_findings(findings)
    titles = [f.title for f, _ in ranked]
    assert titles == ["critical", "medium", "low"]


def test_unknown_severity_rating_bands_cover_full_range():
    # Confidence 0 should floor at Informational, never raise/except.
    result = compute_risk_score(_finding(severity=Severity.INFO, confidence=0.0))
    assert result.score == 0.0
    assert result.rating == "Informational"


# ---------------------------------------------------------------------------
# CVSS-like scoring (core.risk_scoring.compute_cvss / apply_risk_score)
# ---------------------------------------------------------------------------

from core.risk_scoring import compute_cvss  # noqa: E402 - keep grouped with the new tests


def test_compute_cvss_vector_has_expected_shape():
    result = compute_cvss(_finding(severity=Severity.HIGH))
    assert result.vector.startswith("CVSS:3.1/AV:")
    for metric in ("AV:", "AC:", "PR:", "UI:", "S:", "C:", "I:", "A:"):
        assert metric in result.vector


def test_compute_cvss_score_is_bounded_0_to_10():
    for severity in Severity:
        result = compute_cvss(_finding(severity=severity))
        assert 0.0 <= result.score <= 10.0


def test_compute_cvss_critical_outscores_low():
    critical = compute_cvss(_finding(severity=Severity.CRITICAL))
    low = compute_cvss(_finding(severity=Severity.LOW))
    assert critical.score > low.score


def test_compute_cvss_info_severity_scores_zero():
    result = compute_cvss(_finding(severity=Severity.INFO))
    assert result.score == 0.0


def test_compute_cvss_xss_title_requires_user_interaction():
    xss = compute_cvss(_finding(title="Reflected XSS in search", severity=Severity.MEDIUM))
    generic = compute_cvss(_finding(title="Generic Finding", severity=Severity.MEDIUM))
    assert "UI:R" in xss.vector
    assert "UI:N" in generic.vector


def test_compute_cvss_low_confidence_raises_attack_complexity():
    low_conf = compute_cvss(_finding(severity=Severity.HIGH, confidence=0.3))
    high_conf = compute_cvss(_finding(severity=Severity.HIGH, confidence=1.0))
    assert "AC:H" in low_conf.vector
    assert "AC:L" in high_conf.vector
    assert low_conf.score < high_conf.score


def test_apply_risk_score_also_writes_cvss_fields():
    finding = _finding(severity=Severity.CRITICAL)
    assert finding.cvss_vector is None
    assert finding.cvss_score is None

    apply_risk_score(finding)

    assert finding.cvss_vector is not None
    assert finding.cvss_vector.startswith("CVSS:3.1/")
    assert finding.cvss_score is not None
    assert 0.0 <= finding.cvss_score <= 10.0
