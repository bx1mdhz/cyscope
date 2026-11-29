"""Risk scoring for Cyscope.

Risk = 0.50*CVSS + 0.20*exposure + 0.15*exploit_availability + 0.15*asset_importance_scaled
All inputs are 0-10 (asset importance 1-5 is scaled x2). Result is 0-10.
Severity bands: >=9 Critical, >=7 High, >=4 Medium, else Low.
No finding is invented here -- callers only pass what a safe check observed.
"""


def risk_score(cvss, exposure, exploit, importance):
    importance_scaled = max(1, min(5, importance)) * 2
    score = 0.50 * cvss + 0.20 * exposure + 0.15 * exploit + 0.15 * importance_scaled
    return round(max(0.0, min(10.0, score)), 1)


def severity_for(score):
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"


def posture_score(open_vulns):
    """100 minus deductions for open (not fixed / not false-positive) findings."""
    score = 100
    for v in open_vulns:
        sev = v.get("severity") or severity_for(v.get("risk_score", 0))
        score -= {"Critical": 15, "High": 10, "Medium": 5, "Low": 2}.get(sev, 2)
    return max(0, score)
