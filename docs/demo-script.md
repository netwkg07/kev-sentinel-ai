# Interview Demo Script

## 30-second explanation

This project is KEV Sentinel AI, a safe vulnerability triage agent. It checks scanner findings against CISA's Known Exploited Vulnerabilities catalog, scores the risk, and creates reports that security, DevOps, and management can act on.

## Live demo commands

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m kev_sentinel_ai.cli demo --offline
xdg-open reports/kev_sentinel_report.html
```

## What to point out

1. It runs offline for demos.
2. It separates KEV findings from normal CVEs.
3. It gives a clear score and recommendation.
4. It writes JSON, CSV, and HTML.
5. It does not exploit anything.

## Manager-friendly explanation

The project helps answer: "Which vulnerabilities should we fix first?" Instead of treating every CVE equally, it highlights vulnerabilities that are known to be exploited and gives a remediation plan.
