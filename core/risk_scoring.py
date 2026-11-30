"""
NEMESIS-CLI Risk Scoring Engine
================================
Turns a `Finding` (severity + confidence + category + CVE presence) into
a numeric 0-10 risk score, a letter rating, and a short human-readable
rationale, so reports don't just show a raw Nuclei/tool severity label -
they show a consistent, explainable risk number across every module.

This is intentionally a *defensive triage* aid: it helps a tester
prioritize what to look at and write up first. It does not suggest or
automate exploitation.
"""

from __future__ import annotations

from dataclasses import dataclass

from models.finding import Finding, Severity

# Base weight per severity label, on a 0-10 scale.
_SEVERITY_BASE: dict[Severity, float] = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.5,
    Severity.INFO: 0.5,
}

# Small additive boosts for factors that raise real-world priority.
_CVE_BOOST = 0.5  # a mapped CVE means it's a known, catalogued weakness
_EXPOSURE_BOOST: dict[str, float] = {
    # Categories that usually mean "reachable from outside" vs. informational.
    "cve": 0.3,
    "vulnerability": 0.3,
    "network": 0.1,
}

_RATING_BANDS: tuple[tuple[float, str], ...] = (
    (9.0, "Critical"),
    (7.0, "High"),
    (4.0, "Medium"),
    (1.0, "Low"),
    (0.0, "Informational"),
)


@dataclass(frozen=True)
class RiskScore:
    """Result of scoring one finding."""

    score: float  # 0.0 - 10.0
    rating: str  # Critical / High / Medium / Low / Informational
    rationale: str

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.rating} ({self.score:.1f}/10)"


def _rating_for(score: float) -> str:
    for threshold, label in _RATING_BANDS:
        if score >= threshold:
            return label
    return "Informational"  # pragma: no cover - unreachable, bands cover [0, inf)


def compute_risk_score(finding: Finding) -> RiskScore:
    """
    Compute a 0-10 risk score for a single finding.

    Formula (kept deliberately simple and auditable rather than a black
    box): severity base weight, scaled by the module's confidence in the
    finding, plus small boosts for factors that increase real-world
    priority (a known CVE, a network-reachable category).
    """
    base = _SEVERITY_BASE.get(finding.severity, 0.5)
    # Legacy findings without persisted confidence retain the prior scoring behavior.
    confidence = max(0.0, min(1.0, finding.confidence if finding.confidence is not None else 1.0))

    reasons = [f"base weight {base:.1f} for severity '{finding.severity.value}'"]

    scaled = base * confidence
    if confidence < 1.0:
        reasons.append(f"scaled by confidence {confidence:.0%}")

    boost = 0.0
    if finding.cve_id:
        boost += _CVE_BOOST
        reasons.append(f"+{_CVE_BOOST} known CVE ({finding.cve_id})")

    category_key = finding.category.lower()
    exposure_boost = _EXPOSURE_BOOST.get(category_key, 0.0)
    if exposure_boost:
        boost += exposure_boost
        reasons.append(f"+{exposure_boost} category '{finding.category}'")

    final = max(0.0, min(10.0, scaled + boost))
    rating = _rating_for(final)

    rationale = "; ".join(reasons)
    return RiskScore(score=round(final, 1), rating=rating, rationale=rationale)


# ---------------------------------------------------------------------------
# CVSS-like scoring
#
# NEMESIS-CLI's modules don't do manual CVSS assessment (no human picks
# AV/AC/PR/UI/C/I/A per finding) - `compute_risk_score` above is the actual
# triage signal. This section derives a *CVSS v3.1-shaped* vector/score as a
# familiar, portable summary (useful for sharing with teams that expect a
# CVSS string, or for a SARIF/SIEM import) using the official CVSS v3.1 base
# score formula, but the metric values themselves are heuristically inferred
# from severity/category/confidence/title - not an authoritative NVD rating.
# This is documented on `cvss_vector`/`cvss_score` on the Finding model too.
# ---------------------------------------------------------------------------

# CVSS v3.1 base metric weights, Scope: Unchanged (the case that applies to
# every finding type NEMESIS-CLI currently produces - none of our checks
# identify a scope-changing issue, e.g. a sandbox escape).
_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_PR_WEIGHTS_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_CIA_WEIGHTS = {"N": 0.0, "L": 0.22, "H": 0.56}

# Base confidentiality/integrity/availability impact inferred from severity.
# These are intentionally conservative defaults, not a per-finding CVSS
# assessment - see module docstring above.
_SEVERITY_TO_CIA: dict[Severity, tuple[str, str, str]] = {
    Severity.CRITICAL: ("H", "H", "H"),
    Severity.HIGH: ("H", "L", "N"),
    Severity.MEDIUM: ("L", "L", "N"),
    Severity.LOW: ("L", "N", "N"),
    Severity.INFO: ("N", "N", "N"),
}

_UI_REQUIRED_KEYWORDS = ("xss", "clickjack", "csrf", "cross-site")


@dataclass(frozen=True)
class CvssResult:
    """Result of deriving a CVSS v3.1-shaped score for one finding."""

    vector: str
    score: float


def _cvss_roundup(value: float) -> float:
    """CVSS v3.1's official "round up to 1 decimal place" algorithm.

    A plain `round(value, 1)` rounds to nearest, which the CVSS spec
    explicitly forbids (it must always round *up*, e.g. 4.02 -> 4.1 not
    4.0). Implemented per the CVSS v3.1 specification document section 6.
    """
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000
    return (int_input // 10000 + 1) / 10.0


def _infer_cvss_metrics(finding: Finding) -> dict[str, str]:
    """Heuristically infer CVSS v3.1 base metrics for a finding.

    Not a substitute for manual CVSS assessment - see module docstring.
    """
    category_lower = finding.category.lower()
    title_lower = finding.title.lower()

    av = "L" if "local" in category_lower or "post_exploit" in category_lower else "N"
    confidence = finding.confidence if finding.confidence is not None else 1.0
    ac = "H" if confidence < 0.6 else "L"
    pr = "L" if "post_exploit" in category_lower or "privilege" in category_lower else "N"
    ui = "R" if any(keyword in title_lower for keyword in _UI_REQUIRED_KEYWORDS) else "N"
    c, i, a = _SEVERITY_TO_CIA.get(finding.severity, ("N", "N", "N"))

    return {"AV": av, "AC": ac, "PR": pr, "UI": ui, "S": "U", "C": c, "I": i, "A": a}


def _cvss_vector_string(metrics: dict[str, str]) -> str:
    order = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    parts = "/".join(f"{key}:{metrics[key]}" for key in order)
    return f"CVSS:3.1/{parts}"


def compute_cvss(finding: Finding) -> CvssResult:
    """Derive a CVSS v3.1 base score + vector string for a finding, using the
    official base-score formula (Scope: Unchanged) with heuristically
    inferred metric values.
    """
    metrics = _infer_cvss_metrics(finding)

    iss = 1 - ((1 - _CIA_WEIGHTS[metrics["C"]]) * (1 - _CIA_WEIGHTS[metrics["I"]]) * (1 - _CIA_WEIGHTS[metrics["A"]]))
    impact = 6.42 * iss

    exploitability = (
        8.22
        * _AV_WEIGHTS[metrics["AV"]]
        * _AC_WEIGHTS[metrics["AC"]]
        * _PR_WEIGHTS_UNCHANGED[metrics["PR"]]
        * _UI_WEIGHTS[metrics["UI"]]
    )

    if impact <= 0:
        score = 0.0
    else:
        score = _cvss_roundup(min(impact + exploitability, 10.0))

    return CvssResult(vector=_cvss_vector_string(metrics), score=score)


def apply_risk_score(finding: Finding) -> Finding:
    """Compute and write the risk score + CVSS-like vector/score back onto
    the finding in place (`risk_rating`, `cvss_vector`, `cvss_score`),
    returning it.
    """
    result = compute_risk_score(finding)
    finding.risk_rating = str(result)

    cvss = compute_cvss(finding)
    finding.cvss_vector = cvss.vector
    finding.cvss_score = cvss.score

    return finding


def score_findings(findings: list[Finding]) -> list[tuple[Finding, RiskScore]]:
    """Score a batch of findings and return them sorted highest-risk first."""
    scored = [(f, compute_risk_score(f)) for f in findings]
    scored.sort(key=lambda pair: pair[1].score, reverse=True)
    return scored
