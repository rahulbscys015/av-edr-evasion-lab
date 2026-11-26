"""Generate deterministic synthetic endpoint events for the AV/EDR lab.

The events are fabricated for detection-engineering practice. They do not
represent real malware, real infections or operational evasion tooling.
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path


BENIGN_PROCESSES = ["explorer.exe", "chrome.exe", "code.exe", "svchost.exe", "python.exe"]
SENSITIVE_OPERATIONS = ["NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx"]


def event(base: datetime, offset: int, **fields: object) -> dict[str, object]:
    record: dict[str, object] = {
        "timestamp": (base + timedelta(seconds=offset)).isoformat(timespec="seconds"),
        "event_id": 0,
        "technique": "benign",
        "process": "unknown.exe",
        "parent": "explorer.exe",
        "operation": "",
        "benign": True,
    }
    record.update(fields)
    return record


def build_events() -> list[dict[str, object]]:
    rng = random.Random(42)
    base = datetime.now(timezone.utc).replace(microsecond=0)
    events: list[dict[str, object]] = []

    # Benign baseline noise.
    for index in range(12):
        events.append(event(
            base, index,
            event_id=1,
            process=rng.choice(BENIGN_PROCESSES),
            operation="ProcessCreate",
            suspended=False,
        ))

    # Direct syscall pattern: sensitive operation from an unbacked caller.
    for index, operation in enumerate(SENSITIVE_OPERATIONS):
        events.append(event(
            base, 20 + index,
            event_id=10,
            technique="direct_syscall",
            process="lab-host.exe",
            operation=operation,
            caller_module="unbacked",
            suspicious=True,
            benign=False,
        ))

    # Process hollowing pattern: suspended create, cross-process write, image mismatch, resume.
    events.extend([
        event(base, 30, event_id=1, technique="process_hollowing", process="svchost.exe",
              operation="ProcessCreate", suspended=True, benign=False),
        event(base, 31, event_id=10, technique="process_hollowing", process="lab-host.exe",
              target="svchost.exe", operation="WriteProcessMemory",
              access_mask="PROCESS_VM_WRITE", suspended_context=True, benign=False),
        event(base, 32, event_id=7, technique="process_hollowing", process="svchost.exe",
              operation="ImageLoad", image_mismatch=True, benign=False),
        event(base, 33, event_id=8, technique="process_hollowing", process="lab-host.exe",
              target="svchost.exe", operation="ResumeThread", benign=False),
    ])

    # Reflective loading pattern: unbacked executable region and PE header evidence.
    events.extend([
        event(base, 40, event_id=10, technique="reflective_loading", process="lab-host.exe",
              operation="NtProtectVirtualMemory", memory_backing="unbacked", executable=True,
              benign=False),
        event(base, 41, event_id=7, technique="reflective_loading", process="lab-host.exe",
              operation="ImageLoad", memory_backing="unbacked", executable=True,
              pe_header_detected=True, benign=False),
    ])

    events.sort(key=lambda item: str(item["timestamp"]))
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="data/lab_events.jsonl", help="Output JSONL file")
    args = parser.parse_args()

    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for record in build_events():
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    print(f"Wrote {len(build_events())} synthetic events to {target}")


if __name__ == "__main__":
    main()
