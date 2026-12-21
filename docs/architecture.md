# RootGuard architecture

## Components

- `main.py`: CLI entry point.
- `core/scanner.py`: isolates and aggregates module execution.
- `core/logger.py`: UTC timestamps and shared result schema.
- `core/reporter.py`: JSON serialization.
- `modules/process_detection`: M01 process discrepancy checks.
- `modules/syscall_inspection`: M02 syscall-table inspection.
- `modules/file_integrity`: M03 trusted file hash checks.
- `modules/kernel_modules`: M04 loaded module integrity checks.

## Module interface

Each module exports `scan() -> dict`. Required keys:

| Key | Type | Meaning |
|---|---|---|
| module_id | string | M01–M04 |
| module_name | string | Human-readable name |
| timestamp | string | UTC ISO-8601 |
| status | string | MATCH, EXPLAINED, REVIEW, UNKNOWN, UNSUPPORTED, ERROR |
| findings | list | Evidence-backed findings |
| evidence | object | Sources, observations, references, coverage |
| execution_time_seconds | number | Measured runtime |
| errors | list | Errors and limitations |
| comparison_complete | boolean | Whether intended comparison completed |

`MATCH` means a complete comparison against an appropriate trusted reference found no discrepancy. `EXPLAINED` means a difference was accounted for. `REVIEW` means evidence needs investigation. `UNKNOWN` means evidence is insufficient. `UNSUPPORTED` means environment/backend cannot perform the check. `ERROR` means execution failed.

## Evidence and safety

Record source paths, kernel release, tool/backend versions, baseline identity, and relevant timestamps. Avoid secrets and unnecessary personal data. Set `comparison_complete=false` whenever the intended comparison did not complete. Do not write kernel memory, unload modules, modify system binaries, or automatically remediate. CI uses synthetic fixtures only.
