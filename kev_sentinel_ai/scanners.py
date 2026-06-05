from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .models import Finding


def load_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def parse_demo_findings(path: str | Path = "demo-data/sample_scanner_findings.json") -> list[Finding]:
    data = load_json(path)
    return [Finding(**item) for item in data.get("findings", [])]


def parse_trivy_json(path: str | Path, target: str = "unknown-target") -> list[Finding]:
    data = load_json(path)
    findings: list[Finding] = []
    for result in data.get("Results", []):
        asset_type = result.get("Type", "container-or-filesystem")
        for vuln in result.get("Vulnerabilities", []) or []:
            cve = str(vuln.get("VulnerabilityID", "")).upper()
            if not cve.startswith("CVE-"):
                continue
            cvss_score = None
            cvss = vuln.get("CVSS") or {}
            for vendor_score in cvss.values():
                if isinstance(vendor_score, dict) and vendor_score.get("V3Score") is not None:
                    cvss_score = float(vendor_score["V3Score"])
                    break
            findings.append(Finding(
                cve_id=cve,
                package_name=vuln.get("PkgName", "Unknown"),
                installed_version=vuln.get("InstalledVersion", "Unknown"),
                fixed_version=vuln.get("FixedVersion", "Unknown"),
                severity=vuln.get("Severity", "Unknown"),
                cvss_score=cvss_score,
                scanner="trivy",
                target=target,
                asset_type=asset_type,
                raw=vuln,
            ))
    return findings


def parse_grype_json(path: str | Path, target: str = "unknown-target") -> list[Finding]:
    data = load_json(path)
    findings: list[Finding] = []
    for match in data.get("matches", []):
        vuln = match.get("vulnerability", {})
        artifact = match.get("artifact", {})
        cve = str(vuln.get("id", "")).upper()
        if not cve.startswith("CVE-"):
            continue
        cvss_score = None
        cvss_records = vuln.get("cvss") or []
        if cvss_records:
            metrics = cvss_records[0].get("metrics") or {}
            base_score = metrics.get("baseScore")
            if base_score is not None:
                cvss_score = float(base_score)
        fix = vuln.get("fix") or {}
        versions = fix.get("versions") or []
        findings.append(Finding(
            cve_id=cve,
            package_name=artifact.get("name", "Unknown"),
            installed_version=artifact.get("version", "Unknown"),
            fixed_version=", ".join(versions) if versions else "Unknown",
            severity=vuln.get("severity", "Unknown"),
            cvss_score=cvss_score,
            scanner="grype",
            target=target,
            asset_type=artifact.get("type", "container-or-filesystem"),
            raw=match,
        ))
    return findings


def run_external_scanner(scanner: str, target: str, output_path: str | Path) -> Path:
    """Run Trivy or Grype safely. This only scans; it does not exploit anything."""
    scanner = scanner.lower().strip()
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    if scanner not in {"trivy", "grype"}:
        raise ValueError("scanner must be 'trivy' or 'grype'")
    if shutil.which(scanner) is None:
        raise RuntimeError(f"{scanner} is not installed or not in PATH")

    if scanner == "trivy":
        cmd = ["trivy", "image", "--format", "json", "--output", str(output), target]
    else:
        cmd = ["grype", target, "-o", "json"]

    print(f"[scan] Running safe scanner command: {' '.join(cmd)}")
    if scanner == "grype":
        completed = subprocess.run(cmd, check=True, capture_output=True, text=True)
        output.write_text(completed.stdout, encoding="utf-8")
    else:
        subprocess.run(cmd, check=True)
    return output


def collect_local_inventory(output_path: str | Path = "output/local_inventory.json") -> Path:
    """Collect basic local package evidence for Linux demos."""
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    inventory: dict[str, Any] = {"packages": [], "source": "local-linux-package-inventory"}

    commands = [
        (["dpkg-query", "-W", "-f=${Package} ${Version}\n"], "deb"),
        (["rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n"], "rpm"),
    ]
    for cmd, package_type in commands:
        if shutil.which(cmd[0]):
            completed = subprocess.run(cmd, check=False, capture_output=True, text=True)
            if completed.returncode == 0:
                for line in completed.stdout.splitlines():
                    parts = line.split(maxsplit=1)
                    if len(parts) == 2:
                        inventory["packages"].append({"name": parts[0], "version": parts[1], "type": package_type})
                break

    output.write_text(json.dumps(inventory, indent=2), encoding="utf-8")
    return output
