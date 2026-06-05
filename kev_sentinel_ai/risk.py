from __future__ import annotations

from datetime import date

from .models import Finding, KevEntry


def _parse_date(value: str) -> date | None:
    try:
        return date.fromisoformat(value)
    except Exception:
        return None


def calculate_risk_score(finding: Finding, kev_entry: KevEntry | None = None) -> int:
    score = 10

    if kev_entry:
        score += 40

    if finding.cvss_score is not None:
        if finding.cvss_score >= 9.0:
            score += 20
        elif finding.cvss_score >= 7.0:
            score += 12
        elif finding.cvss_score >= 4.0:
            score += 6

    severity = finding.severity.lower()
    if severity == "critical":
        score += 10
    elif severity == "high":
        score += 7
    elif severity == "medium":
        score += 3

    if finding.internet_exposed:
        score += 15
    if finding.production_asset:
        score += 10
    if finding.privileged_component:
        score += 10

    if kev_entry and kev_entry.due_date:
        due = _parse_date(kev_entry.due_date)
        if due and due < date.today():
            score += 10

    return min(score, 100)


def risk_level(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"
