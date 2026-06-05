from __future__ import annotations

import argparse
from pathlib import Path

from .agent import KEVSentinelAgent
from .kev import fetch_cisa_kev, load_kev_catalog
from .scanners import collect_local_inventory, run_external_scanner


def print_summary(results, reports):
    print("\nKEV Sentinel AI Summary")
    print("=" * 28)
    print(f"Total findings: {len(results)}")
    print(f"KEV matches: {sum(1 for r in results if r.kev_match)}")
    print(f"Critical: {sum(1 for r in results if r.risk_level == 'Critical')}")
    print(f"High: {sum(1 for r in results if r.risk_level == 'High')}")
    print("\nTop findings:")
    for result in results[:5]:
        f = result.finding
        print(f"- {result.risk_level} {result.risk_score}/100 | {f.cve_id} | {f.package_name} | KEV={result.kev_match}")
    print("\nReports written:")
    for name, path in reports.items():
        print(f"- {name}: {path}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="KEV Sentinel AI - safe CISA KEV triage agent")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="Run offline-friendly demo mode")
    demo.add_argument("--offline", action="store_true", help="Use local cache or demo KEV data")
    demo.add_argument("--reports-dir", default="reports")

    triage = sub.add_parser("triage", help="Triage Trivy, Grype, or demo JSON findings")
    triage.add_argument("--scanner", required=True, choices=["demo", "trivy", "grype"])
    triage.add_argument("--input", required=True)
    triage.add_argument("--target", default="unknown-target")
    triage.add_argument("--offline", action="store_true")
    triage.add_argument("--reports-dir", default="reports")

    update = sub.add_parser("update-kev", help="Update local CISA KEV cache")
    update.add_argument("--cache", default=".cache/known_exploited_vulnerabilities.json")

    inventory = sub.add_parser("inventory", help="Collect basic local Linux package inventory")
    inventory.add_argument("--output", default="output/local_inventory.json")

    scan = sub.add_parser("scan-image", help="Run Trivy or Grype against a container image")
    scan.add_argument("--scanner", required=True, choices=["trivy", "grype"])
    scan.add_argument("--target", required=True, help="Container image, e.g., nginx:latest")
    scan.add_argument("--output", default="output/scanner-output.json")
    scan.add_argument("--offline", action="store_true")
    scan.add_argument("--reports-dir", default="reports")

    return parser


def main() -> None:
    args = build_parser().parse_args()

    if args.command == "update-kev":
        data = fetch_cisa_kev(Path(args.cache))
        print(f"Updated KEV cache with {len(data.get('vulnerabilities', []))} entries: {args.cache}")
        return

    if args.command == "inventory":
        output = collect_local_inventory(args.output)
        print(f"Wrote local inventory: {output}")
        return

    if args.command == "scan-image":
        output = run_external_scanner(args.scanner, args.target, args.output)
        agent = KEVSentinelAgent(offline=args.offline, reports_dir=args.reports_dir)
        results, reports = agent.run(scanner=args.scanner, input_path=output, target=args.target)
        print_summary(results, reports)
        return

    if args.command == "demo":
        agent = KEVSentinelAgent(offline=args.offline, reports_dir=args.reports_dir)
        results, reports = agent.run(
            scanner="demo",
            input_path="demo-data/sample_scanner_findings.json",
            target="demo-linux-container"
        )
        print_summary(results, reports)
        return

    if args.command == "triage":
        agent = KEVSentinelAgent(offline=args.offline, reports_dir=args.reports_dir)
        results, reports = agent.run(scanner=args.scanner, input_path=args.input, target=args.target)
        print_summary(results, reports)
        return


if __name__ == "__main__":
    main()
