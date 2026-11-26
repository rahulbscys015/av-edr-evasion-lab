# Reflective loading — defensive view

## Concept

Reflective loading manually maps a PE image into memory instead of using the
standard `LoadLibrary` path. Because the standard loader is bypassed, some
module-load callbacks and userland hooks may not fire.

This note describes detection concepts only. It does **not** include a manual
mapper, loader stub or PE relocation code.

## Why it matters

A module can execute while missing the provenance that defenders normally
expect: a signed file path, a standard loader event and a predictable memory
backing type.

## Defensive telemetry

- Executable memory regions with no corresponding on-disk image.
- RX/RWX transitions followed by execution from the new region.
- PE headers or section names found in unbacked memory.
- Module-load telemetry gaps for code that behaves like a DLL.
- Network or file activity immediately before unbacked execution.

## Detection ideas

| Signal | Interpretation | Confidence |
| --- | --- | --- |
| Unbacked RX/RWX memory plus execution | Possible reflective load | High |
| PE header in unbacked region | Strong manual-mapping indicator | High |
| Missing module-load event for active code | Provenance gap | Medium |

## False-positive sources

- Just-in-time compilers and scripting engines.
- .NET and Java runtimes generating executable code.
- Security products using in-memory components.

Use memory provenance and process lineage together to reduce noise.
