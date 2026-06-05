# Safety Model

KEV Sentinel AI is defensive only.

## Allowed behavior

- Download public KEV data.
- Parse scanner output.
- Run safe vulnerability scanners when installed.
- Generate reports.
- Recommend patching, compensating controls, validation, and change tracking.

## Not allowed in this project

- Exploitation.
- Payload generation.
- Credential dumping.
- Persistence.
- Evasion.
- Unauthorized scanning.
- Instructions to attack public systems.

## Safe-mode principle

The agent should help defenders prioritize and remediate risk. It should never prove exploitability by attacking a system.
