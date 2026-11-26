"""Triage synthetic AV/EDR lab events with simple, explainable rules."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def load_events(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def evaluate(event: dict[str, Any]) -> tuple[str, str] | None:
    """Return (technique, reason) when an event matches a detection idea."""
    technique = str(event.get("technique", "benign"))

    if event.get("caller_module") == "unbacked" and str(event.get("operation", "")).startswith("Nt"):
        return "direct_syscall", "sensitive syscall from unbacked caller"

    if event.get("suspended") is True or event.get("image_mismatch") is True:
        return "process_hollowing", "suspended process or image/path mismatch"

    if event.get("suspended_context") is True:
        return "process_hollowing", "cross-process write after suspended create"

    if event.get("memory_backing") == "unbacked" and event.get("executable") is True:
        return "reflective_loading", "unbacked executable memory"

    if technique in {"direct_syscall", "process_hollowing", "reflective_loading"}:
        return technique, "labelled technique event"
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="data/lab_events.jsonl", help="Input JSONL file")
    parser.add_argument("--out", default="results/detections.json", help="Detection output JSON")
    args = parser.parse_args()

    events = load_events(Path(args.input))
    findings: list[dict[str, Any]] = []
    for event in events:
        match = evaluate(event)
        if match:
            technique, reason = match
            findings.append({
                "timestamp": event.get("timestamp"),
                "technique": technique,
                "reason": reason,
                "process": event.get("process"),
                "event_id": event.get("event_id"),
            })

    counts = Counter(item["technique"] for item in findings)
    summary = {
        "events_read": len(events),
        "findings": len(findings),
        "by_technique": dict(sorted(counts.items())),
    }

    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"summary": summary, "findings": findings}, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"Events read: {summary['events_read']}")
    print(f"Findings:    {summary['findings']}")
    for technique, count in summary["by_technique"].items():
        print(f"  {technique}: {count}")
    print(f"Wrote {target}")


if __name__ == "__main__":
    main()
