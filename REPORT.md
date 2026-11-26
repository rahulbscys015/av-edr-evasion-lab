# AV/EDR Evasion Lab — Detection Engineering Report

**Repository:** https://github.com/rahulbscys015/av-edr-evasion-lab  
**Classification:** Public educational material  
**Scope:** Defensive study only. No operational evasion code is included.

## 1. Executive summary

This lab studies three endpoint-evasion concepts from a blue-team perspective:

1. **Direct syscalls** — avoiding userland API hooks by issuing system calls
   directly.
2. **Process hollowing** — replacing the image of a suspended legitimate process
   with another executable image.
3. **Reflective loading** — manually mapping a PE image into memory instead of
   using the standard loader.

The practical output is a synthetic telemetry generator, a rule-based triage
script, Sysmon/Sigma-style detection content and per-technique analysis notes.
The central finding is that each technique produces correlated, durable signals:
process-lifecycle anomalies, unbacked executable memory, module-provenance
gaps, and kernel/ETW events that are not removed by userland-hook bypass.

## 2. Lab methodology

### 2.1 Environment model

The lab is designed around an isolated Windows 11 virtual machine with:

- Sysmon for process, image-load and process-access events;
- ETW for syscall and module-loading telemetry;
- a local event collector that writes JSON Lines;
- no connection to a production domain or security-control plane.

### 2.2 Data source

`scripts/generate_lab_events.py` creates deterministic synthetic events with a
fixed seed. Events include benign noise and labelled examples for the three
techniques. This keeps the repository self-contained and avoids shipping real
malware or captured victim data.

### 2.3 Analysis method

`scripts/analyze_lab_events.py` applies simple, explainable heuristics:

- suspicious process-access rights combined with a suspended or unusual parent;
- image-load events whose backing is marked `unbacked`;
- syscall events whose caller module is missing or anomalous;
- sequence correlation between process creation, memory writes and thread resume.

The script produces `results/detections.json` with one record per flagged event.

## 3. Findings by technique

### 3.1 Direct syscalls

**Concept.** Userland API hooks can be skipped by invoking the native syscall
interface directly. The defensive consequence is not that the activity becomes
invisible; it merely moves the useful signal from userland API monitoring to
kernel/ETW telemetry.

**Durable signals.**

- Syscall origin that does not match the expected module for the process.
- Call stacks containing unbacked or unsigned executable regions.
- Unusual sequences of memory-protection and memory-write syscalls from a
  process that does not normally perform them.

**Detection confidence:** medium to high when ETW call-stack data is available;
low when only userland API hooks are used.

### 3.2 Process hollowing

**Concept.** A legitimate process is created in a suspended state, its image is
replaced in memory, and execution is resumed. The process name may still look
benign while the mapped image no longer matches the on-disk executable.

**Durable signals.**

- `CreateProcess` with a suspended flag followed by cross-process memory writes.
- `PROCESS_VM_WRITE` / `PROCESS_VM_OPERATION` access to an unrelated process.
- Image-load or PEB entry-point metadata that disagrees with the parent process
  and command line.
- Resume of the primary thread shortly after memory writes.

**Detection confidence:** high when process-access and image-load events are
correlated; medium when only process-creation logs are collected.

### 3.3 Reflective loading

**Concept.** A PE image is manually mapped into memory without `LoadLibrary`.
This can avoid standard module-load callbacks, but the mapped image still needs
executable memory and typically leaves provenance gaps.

**Durable signals.**

- Executable memory regions with no corresponding on-disk image.
- Module-load telemetry missing for a region that behaves like a module.
- RX/RWX memory transitions followed by execution from the new region.
- Memory-scan hits for PE headers in unbacked regions.

**Detection confidence:** high with memory/EDR telemetry; low with process-only
logs.

## 4. Detection matrix

| Technique | Sysmon | ETW / kernel | EDR memory telemetry | Sigma coverage |
| --- | --- | --- | --- | --- |
| Direct syscalls | Indirect: unusual process-access patterns | High value: syscall and stack provenance | High value: unbacked call stacks | `detections/sigma.yml` |
| Process hollowing | High value: process access, image load, remote thread | Medium value: thread and image callbacks | High value: PEB/image mismatch | `detections/sigma.yml` |
| Reflective loading | Medium value: image-load gaps | Medium value: module/ETW gaps | High value: unbacked executable memory | `detections/sigma.yml` |

## 5. Recommendations

1. Collect Sysmon event IDs **1, 7, 8, 10 and 11** at minimum.
2. Enable ETW syscall and module providers where supported.
3. Correlate process creation with later memory and thread events rather than
   relying on single-event alerts.
4. Treat unbacked executable memory as a high-severity signal when paired with
   recent cross-process activity.
5. Tune rules against a benign baseline to control false positives from
   legitimate injectors, debuggers, security tools and application launchers.

## 6. Limitations

- Synthetic events demonstrate analysis logic; they are not a substitute for a
  live instrumented VM.
- Detection confidence depends heavily on telemetry depth. Userland-only
  visibility is insufficient for direct syscalls.
- Rule logic is intentionally simple and should be adapted to local naming,
  process baselines and EDR schemas.
- This report does not provide, request or endorse operational bypass code.

## 7. Conclusion

Modern endpoint evasion is best studied as a telemetry problem. Direct syscalls,
process hollowing and reflective loading each evade a different narrow
assumption, but all leave correlated evidence across process, memory and kernel
layers. A layered detection strategy that combines those layers is more robust
than any single hook or signature.

## 8. Reproduce the analysis

```powershell
python scripts/generate_lab_events.py --out data/lab_events.jsonl
python scripts/analyze_lab_events.py --input data/lab_events.jsonl
```

Review the console summary and `results/detections.json`.
