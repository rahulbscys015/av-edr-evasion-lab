# Process hollowing — defensive view

## Concept

Process hollowing creates a legitimate-looking process in a suspended state,
replaces its in-memory image and then resumes execution. The on-disk executable
and the process name can remain benign while the running image differs.

This note is conceptual. It does **not** include injection code, API sequences
for performing the replacement, or payload examples.

## Why it matters

Process-name-based allowlisting and simple parent/child rules can be misled. The
defender must compare process identity, image metadata, memory contents and
thread state.

## Defensive telemetry

- Process creation with a suspended primary thread.
- Cross-process access with `PROCESS_VM_WRITE` or `PROCESS_VM_OPERATION`.
- Image-load events that do not align with the executable path.
- PEB or entry-point metadata differing from the on-disk image.
- Resume of the primary thread shortly after memory writes.

## Detection ideas

| Signal | Interpretation | Confidence |
| --- | --- | --- |
| Suspended create + cross-process write | Strong hollowing candidate | High |
| Image/path mismatch on a signed host binary | Possible image replacement | High |
| Remote-thread or resume after write | Execution hand-off | Medium to high |

## False-positive sources

- Legitimate debuggers, process injectors and application compatibility tools.
- Software updaters that patch running processes.
- Security tooling that inspects or instruments other processes.

Correlate at least two signals before assigning high severity.
