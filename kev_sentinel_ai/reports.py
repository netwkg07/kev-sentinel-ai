from __future__ import annotations

import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path

from .models import TriageResult


def write_json(results: list[TriageResult], output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "KEV Sentinel AI",
        "safe_mode": True,
        "count": len(results),
        "results": [result.to_dict() for result in results],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def write_csv(results: list[TriageResult], output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "risk_level", "risk_score", "kev_match", "cve_id", "package_name", "installed_version",
        "fixed_version", "severity", "cvss_score", "scanner", "target", "vendor_project",
        "product", "due_date", "recommendation"
    ]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for result in results:
            finding = result.finding
            kev = result.kev_entry
            writer.writerow({
                "risk_level": result.risk_level,
                "risk_score": result.risk_score,
                "kev_match": result.kev_match,
                "cve_id": finding.cve_id,
                "package_name": finding.package_name,
                "installed_version": finding.installed_version,
                "fixed_version": finding.fixed_version,
                "severity": finding.severity,
                "cvss_score": finding.cvss_score,
                "scanner": finding.scanner,
                "target": finding.target,
                "vendor_project": kev.vendor_project if kev else "",
                "product": kev.product if kev else "",
                "due_date": kev.due_date if kev else "",
                "recommendation": result.recommendation,
            })
    return path


def write_html(results: list[TriageResult], output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    critical = sum(1 for r in results if r.risk_level == "Critical")
    high = sum(1 for r in results if r.risk_level == "High")
    kev = sum(1 for r in results if r.kev_match)
    rows = []
    for result in sorted(results, key=lambda r: r.risk_score, reverse=True):
        finding = result.finding
        kev_entry = result.kev_entry
        rows.append(f"""
        <tr>
          <td>{html.escape(result.risk_level)}</td>
          <td>{result.risk_score}</td>
          <td>{'Yes' if result.kev_match else 'No'}</td>
          <td>{html.escape(finding.cve_id)}</td>
          <td>{html.escape(finding.package_name)}</td>
          <td>{html.escape(finding.installed_version)}</td>
          <td>{html.escape(finding.fixed_version)}</td>
          <td>{html.escape(finding.scanner)}</td>
          <td>{html.escape(kev_entry.due_date if kev_entry else '')}</td>
          <td>{html.escape(result.recommendation)}</td>
        </tr>
        """)
    doc = f"""
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>KEV Sentinel AI Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 32px; color: #1f2937; }}
    h1 {{ margin-bottom: 0; }}
    .subtitle {{ color: #4b5563; margin-top: 6px; }}
    .cards {{ display: flex; gap: 16px; margin: 24px 0; flex-wrap: wrap; }}
    .card {{ border: 1px solid #d1d5db; border-radius: 10px; padding: 16px; min-width: 150px; background: #f9fafb; }}
    .number {{ font-size: 32px; font-weight: bold; }}
    table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
    th, td {{ border: 1px solid #d1d5db; padding: 8px; vertical-align: top; }}
    th {{ background: #111827; color: white; text-align: left; }}
    .safe {{ margin-top: 24px; padding: 12px; background: #ecfdf5; border: 1px solid #10b981; border-radius: 8px; }}
  </style>
</head>
<body>
  <h1>KEV Sentinel AI Report</h1>
  <p class="subtitle">CISA KEV Vulnerability Triage & Remediation Agent</p>

  <div class="cards">
    <div class="card"><div class="number">{len(results)}</div><div>Total Findings</div></div>
    <div class="card"><div class="number">{kev}</div><div>KEV Matches</div></div>
    <div class="card"><div class="number">{critical}</div><div>Critical</div></div>
    <div class="card"><div class="number">{high}</div><div>High</div></div>
  </div>

  <table>
    <thead>
      <tr>
        <th>Risk</th><th>Score</th><th>KEV</th><th>CVE</th><th>Package</th><th>Installed</th><th>Fixed</th><th>Scanner</th><th>Due</th><th>Recommendation</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows)}
    </tbody>
  </table>

  <div class="safe">
    <strong>Safe mode:</strong> This report is defensive only. It does not perform exploitation or intrusive testing.
  </div>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")
    return path
