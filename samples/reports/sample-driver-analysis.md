# Sample Driver Analysis Report

- **Sample name:** `example.sys`
- **Date:** 2026-08-19
- **Environment:** Windows 11 VM, isolated virtual network

## Static Metadata Summary

- PE parsed: yes
- Architecture: x64
- Kernel-driver candidate: yes

## Section Observations

- `.text` entropy: 6.42
- `.rdata` entropy: 5.11
- `.pdata` entropy: 4.75

## Findings

1. No RWX sections found.
2. No high-entropy sections above alert threshold.
3. No malformed PE metadata detected.

## Defensive Actions

- Keep hash and report in internal threat-intel index.
- Add telemetry checks for unexpected driver load attempts.
