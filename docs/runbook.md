# Runbook

## Daily KEV update check

```bash
python -m kev_sentinel_ai.cli update-kev
```

## Offline mode

```bash
python -m kev_sentinel_ai.cli demo --offline
```

## Trivy workflow

```bash
mkdir -p output reports
trivy image --format json --output output/trivy-nginx.json nginx:latest
python -m kev_sentinel_ai.cli triage --scanner trivy --input output/trivy-nginx.json --target nginx:latest
```

## Grype workflow

```bash
mkdir -p output reports
grype nginx:latest -o json > output/grype-nginx.json
python -m kev_sentinel_ai.cli triage --scanner grype --input output/grype-nginx.json --target nginx:latest
```

## Evidence to save

- Scanner command used
- Scanner JSON output
- KEV cache date
- HTML report screenshot
- CSV remediation list
- Git commit link

## Troubleshooting

### `trivy: command not found`

Install Trivy or use demo mode.

### `grype: command not found`

Install Grype or use demo mode.

### Live KEV update fails

Use `--offline`. The agent will fall back to the cache or demo KEV file.
