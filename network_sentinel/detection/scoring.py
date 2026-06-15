from __future__ import annotations

from network_sentinel.storage.models import Finding

PENALTIES = {
    "Critical": 30,
    "High": 15,
    "Medium": 7,
    "Low": 2,
    "Informational": 0,
}


def calculate_risk_score(findings: list[Finding]) -> int:
    score = 100
    for finding in findings:
        score -= PENALTIES.get(finding.severity, 0)
    return max(0, score)
