# kernel-security-research

A Windows-focused **defensive** kernel-security research project for analyzing kernel-mode drivers in a controlled environment.

## Security Goals

- Improve understanding of driver metadata and risk indicators.
- Support detection and defensive monitoring use cases.
- Produce repeatable research artifacts without bypassing security controls.
- Avoid functionality that compromises systems or disables protections.

## Repository Layout

- `kernel-security-research.sln` - Visual Studio solution.
- `src/DriverResearchToolkit/` - static driver-analysis utilities and diagnostics logging.
- `docs/project-structure.md` - detailed structure explanation.
- `docs/research-workflow.md` - safe testing and lab workflow.
- `samples/reports/sample-driver-analysis.md` - sample research documentation output.

## What the Toolkit Does

`DriverResearchToolkit` performs defensive static checks on a supplied `.sys` file:

- validates PE headers,
- identifies architecture and kernel-driver indicators,
- reviews section permissions (including RWX checks),
- computes section entropy to flag potential packing/obfuscation,
- writes diagnostics to `logs/analysis.log`.

## Safe Testing Practices

- Run samples only in isolated, disposable VMs.
- Keep host and guest environments segmented.
- Snapshot VMs before experiments.
- Maintain an auditable research log for every sample.
- Use this project for defensive analysis only.

## Build with Visual Studio

1. Install **Visual Studio 2022** with **Desktop development with C++**.
2. Open `kernel-security-research.sln`.
3. Select `Debug|x64` or `Release|x64`.
4. Build the solution (`Build > Build Solution`).
5. Run from Developer Command Prompt or Visual Studio:

   ```powershell
   .\x64\Debug\DriverResearchToolkit.exe C:\Samples\example.sys
   ```

## Research Documentation

Use `samples/reports/sample-driver-analysis.md` as a baseline template for repeatable notes and defensive recommendations.
