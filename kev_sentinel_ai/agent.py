from __future__ import annotations

from pathlib import Path

from .kev import load_kev_catalog
from .models import Finding, TriageResult
from .recommendations import build_recommendation
from .reports import write_csv, write_html, write_json
from .risk import calculate_risk_score, risk_level
from .scanners import parse_demo_findings, parse_grype_json, parse_trivy_json


class KEVSentinelAgent:
    """Safe-by-default defensive vulnerability triage agent."""

    def __init__(self, offline: bool = False, reports_dir: str | Path = "reports") -> None:
        self.offline = offline
        self.reports_dir = Path(reports_dir)
        self.kev_catalog = load_kev_catalog(offline=offline)

    def load_findings(self, scanner: str, input_path: str | Path, target: str) -> list[Finding]:
        scanner = scanner.lower().strip()
        if scanner == "demo":
            return parse_demo_findings(input_path)
        if scanner == "trivy":
            return parse_trivy_json(input_path, target=target)
        if scanner == "grype":
            return parse_grype_json(input_path, target=target)
        raise ValueError("scanner must be demo, trivy, or grype")

    def triage(self, findings: list[Finding]) -> list[TriageResult]:
        results: list[TriageResult] = []
        for finding in findings:
            kev_entry = self.kev_catalog.get(finding.cve_id.upper())
            score = calculate_risk_score(finding, kev_entry)
            level = risk_level(score)
            recommendation = build_recommendation(finding, kev_entry, level)
            evidence = [
                f"scanner={finding.scanner}",
                f"target={finding.target}",
                f"package={finding.package_name}",
                f"installed_version={finding.installed_version}",
                f"kev_match={bool(kev_entry)}",
            ]
            results.append(TriageResult(
                finding=finding,
                kev_match=bool(kev_entry),
                risk_score=score,
                risk_level=level,
                recommendation=recommendation,
                kev_entry=kev_entry,
                evidence=evidence,
            ))
        return sorted(results, key=lambda r: r.risk_score, reverse=True)

    def write_reports(self, results: list[TriageResult]) -> dict[str, Path]:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        return {
            "json": write_json(results, self.reports_dir / "kev_sentinel_report.json"),
            "csv": write_csv(results, self.reports_dir / "kev_sentinel_report.csv"),
            "html": write_html(results, self.reports_dir / "kev_sentinel_report.html"),
        }

    def run(self, scanner: str, input_path: str | Path, target: str) -> tuple[list[TriageResult], dict[str, Path]]:
        findings = self.load_findings(scanner=scanner, input_path=input_path, target=target)
        results = self.triage(findings)
        reports = self.write_reports(results)
        return results, reports
