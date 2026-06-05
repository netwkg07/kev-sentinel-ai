from kev_sentinel_ai.models import Finding, KevEntry
from kev_sentinel_ai.risk import calculate_risk_score, risk_level


def test_kev_critical_internet_exposed_scores_critical():
    finding = Finding(
        cve_id="CVE-2021-44228",
        package_name="log4j-core",
        installed_version="2.14.1",
        fixed_version="2.17.1",
        severity="Critical",
        cvss_score=10.0,
        internet_exposed=True,
        production_asset=True,
    )
    kev = KevEntry(cve_id="CVE-2021-44228", due_date="2021-12-24")
    score = calculate_risk_score(finding, kev)
    assert score == 100
    assert risk_level(score) == "Critical"


def test_non_kev_medium_scores_lower():
    finding = Finding(
        cve_id="CVE-2024-0001",
        package_name="example-lib",
        severity="Medium",
        cvss_score=5.0,
    )
    score = calculate_risk_score(finding, None)
    assert score < 40
    assert risk_level(score) in {"Low", "Medium"}
