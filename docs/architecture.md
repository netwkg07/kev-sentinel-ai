# Architecture

KEV Sentinel AI uses a four-stage defensive workflow.

```text
[Scanner Output / Inventory]
          |
          v
[KEV Sentinel Agent]
          |
          +--> CISA KEV cache/live update
          +--> CVE matcher
          +--> risk scoring engine
          +--> remediation recommendation builder
          |
          v
[Reports: JSON / CSV / HTML]
```

## Components

- `kev.py` downloads and caches the CISA KEV feed.
- `scanners.py` parses demo, Trivy, and Grype JSON output.
- `risk.py` calculates explainable risk scores.
- `recommendations.py` creates safe remediation guidance.
- `reports.py` creates manager and technical outputs.
- `agent.py` connects the full workflow.

## Design goals

- Safe-by-default defensive behavior.
- Offline demo mode for interviews.
- Clear evidence trail for digital-forensics style reporting.
- GitHub Actions smoke test.
- Simple Python implementation that can grow into FastAPI, a dashboard, or Slack/Teams alerts later.
