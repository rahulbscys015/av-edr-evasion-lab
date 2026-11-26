# Safe lab setup

## Principles

- Use an isolated Windows virtual machine owned by you.
- Do not connect the lab to a production domain or corporate network.
- Do not run real malware or operational evasion tooling.
- Use the synthetic event generator in this repository for analysis practice.

## Recommended components

| Component | Purpose |
| --- | --- |
| Windows 11 VM | Isolated guest OS |
| Sysmon | Process, image-load, process-access and remote-thread events |
| ETW | Syscall and module-load telemetry |
| JSONL collector | Store synthetic or lab events for offline analysis |
| This repository's scripts | Generate and triage synthetic events |

## Minimal Sysmon scope

Use `detections/sysmon-config.xml` as a starting point. It targets:

- process creation (event 1);
- image load (event 7);
- remote thread creation (event 8);
- process access (event 10);
- file creation (event 11).

Tune exclusions for your own VM so routine system activity does not dominate the
dataset.

## Exercise workflow

1. Start the isolated VM and confirm logging.
2. Generate synthetic events on the host:
   `python scripts/generate_lab_events.py --out data/lab_events.jsonl`
3. Triage them:
   `python scripts/analyze_lab_events.py --input data/lab_events.jsonl`
4. Compare the generated findings with `REPORT.md`.
5. Adapt the Sigma rules to your log schema.

## Out of scope

This lab does not provide operational bypass code, shellcode, syscalls stubs or
instructions for evading a production endpoint-security product.
