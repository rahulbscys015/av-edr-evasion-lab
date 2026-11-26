# Direct syscalls — defensive view

## Concept

Windows userland APIs such as `VirtualAlloc`, `WriteProcessMemory` and
`CreateProcess` normally transition into kernel functions through `ntdll.dll`.
Security products may place hooks in userland to observe those calls. Direct
syscalls bypass that layer by invoking the native syscall interface without the
hooked wrapper.

This note describes the concept only. It does **not** provide assembly stubs,
syscall numbers or implementation code.

## Why it matters

A control that depends only on userland hooks loses visibility. The activity
still crosses the kernel boundary, so kernel callbacks, ETW and hardware-assisted
telemetry can still observe it.

## Defensive telemetry

- ETW syscall events with caller address and module provenance.
- Call stacks containing unbacked or unsigned executable memory.
- Memory-protection and write operations from processes that rarely perform them.
- Correlation with process lineage and recent network or file activity.

## Detection ideas

| Signal | Interpretation | Confidence |
| --- | --- | --- |
| Caller module missing for a sensitive syscall | Possible direct syscall or unpacked code | Medium |
| Unbacked executable address in call stack | Possible manual mapping or shellcode | High |
| Sensitive syscall burst after suspicious process access | Possible injection chain | High |

## False-positive sources

- Security products and debuggers that intentionally use low-level interfaces.
- Legitimate packers and application launchers.
- Antivirus and EDR components themselves.

Tune against a clean baseline and correlate with process identity before
escalating.
