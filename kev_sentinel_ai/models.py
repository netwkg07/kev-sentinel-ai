from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class KevEntry:
    cve_id: str
    vendor_project: str = "Unknown"
    product: str = "Unknown"
    vulnerability_name: str = "Unknown vulnerability"
    date_added: str = ""
    short_description: str = ""
    required_action: str = "Apply vendor remediation guidance."
    due_date: str = ""
    known_ransomware_campaign_use: str = "Unknown"
    notes: str = ""
    cwes: list[str] = field(default_factory=list)

    @staticmethod
    def from_cisa(raw: dict[str, Any]) -> "KevEntry":
        return KevEntry(
            cve_id=raw.get("cveID", raw.get("cve_id", "")).upper(),
            vendor_project=raw.get("vendorProject", raw.get("vendor_project", "Unknown")),
            product=raw.get("product", "Unknown"),
            vulnerability_name=raw.get("vulnerabilityName", raw.get("vulnerability_name", "Unknown vulnerability")),
            date_added=raw.get("dateAdded", raw.get("date_added", "")),
            short_description=raw.get("shortDescription", raw.get("short_description", "")),
            required_action=raw.get("requiredAction", raw.get("required_action", "Apply vendor remediation guidance.")),
            due_date=raw.get("dueDate", raw.get("due_date", "")),
            known_ransomware_campaign_use=raw.get("knownRansomwareCampaignUse", raw.get("known_ransomware_campaign_use", "Unknown")),
            notes=raw.get("notes", ""),
            cwes=raw.get("cwes") or [],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    cve_id: str
    package_name: str = "Unknown"
    installed_version: str = "Unknown"
    fixed_version: str = "Unknown"
    severity: str = "Unknown"
    cvss_score: float | None = None
    scanner: str = "manual"
    target: str = "unknown-target"
    asset_type: str = "unknown"
    internet_exposed: bool = False
    production_asset: bool = False
    privileged_component: bool = False
    source_file: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TriageResult:
    finding: Finding
    kev_match: bool
    risk_score: int
    risk_level: str
    recommendation: str
    kev_entry: KevEntry | None = None
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["finding"] = self.finding.to_dict()
        data["kev_entry"] = self.kev_entry.to_dict() if self.kev_entry else None
        return data
