from __future__ import annotations

from .models import Finding, KevEntry


def build_recommendation(finding: Finding, kev_entry: KevEntry | None, risk_level: str) -> str:
    parts: list[str] = []

    if kev_entry:
        parts.append(
            f"Urgent: {finding.cve_id} is listed in CISA KEV, which means it is known to be exploited in the wild."
        )
        if kev_entry.required_action:
            parts.append(f"CISA action: {kev_entry.required_action}")
        if kev_entry.due_date:
            parts.append(f"Track remediation against KEV due date: {kev_entry.due_date}.")
    else:
        parts.append(
            f"{finding.cve_id} was not matched to the local KEV catalog, but it should still be reviewed based on scanner severity and asset context."
        )

    if finding.fixed_version and finding.fixed_version.lower() != "unknown":
        parts.append(f"Upgrade {finding.package_name} from {finding.installed_version} to fixed version {finding.fixed_version} or later.")
    else:
        parts.append(f"Check vendor guidance for {finding.package_name}; no fixed version was provided by scanner output.")

    if finding.internet_exposed:
        parts.append("Because the asset is internet-exposed, prioritize patching, compensating controls, or temporary isolation.")
    if finding.production_asset:
        parts.append("Create a change ticket and schedule remediation with rollback notes because this is marked as production.")

    parts.append("Do not attempt exploitation. Validate with safe rescanning after remediation.")
    parts.append(f"Recommended priority: {risk_level}.")
    return " ".join(parts)
