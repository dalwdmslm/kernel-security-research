# Project Structure

This repository is intentionally defensive and research-only.

- `kernel-security-research.sln` - Visual Studio solution entry point.
- `src/DriverResearchToolkit/` - C++17 console toolkit for static kernel-driver metadata analysis.
  - `main.cpp` - CLI entry point and summary output.
  - `DriverAnalyzer.*` - defensive PE/section inspection routines.
  - `Logger.*` - console + file diagnostics logging (`logs/analysis.log`).
- `docs/research-workflow.md` - repeatable, controlled research process.
- `samples/reports/sample-driver-analysis.md` - example report format and expected findings.
- `logs/` - runtime diagnostics output directory.
