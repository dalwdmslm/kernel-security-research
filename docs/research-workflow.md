# Controlled Driver Research Workflow

## Goals

1. Analyze kernel-mode driver binaries in an isolated lab.
2. Document findings that improve detection, hardening, and incident response.
3. Avoid offensive functionality and avoid bypassing platform protections.

## Safe Lab Baseline

- Use disposable VMs with snapshots.
- Keep host and guest separated (no shared clipboard/folders unless required).
- Enable Windows Defender and kernel security features by default.
- Prefer static analysis first; only use dynamic analysis when explicitly approved.

## Suggested Analysis Sequence

1. Acquire sample and record provenance.
2. Run `DriverResearchToolkit.exe <driver.sys>` for static metadata review.
3. Capture findings:
   - architecture and PE integrity,
   - suspicious sections (RWX),
   - high-entropy sections,
   - parser errors or malformed metadata.
4. Save logs from `logs/analysis.log` and attach to a research note.
5. If deeper analysis is required, use controlled debugger tracing in a VM and document every action.

## Reporting Expectations

- Include hash, source, and timestamp.
- Separate facts from hypotheses.
- Include defensive recommendations (blocking, monitoring, hardening).
