# RootGuard – Linux Rootkit Detection System

C-DAC PGCP-ITISS group project for identifying indicators of Linux rootkits through independent, evidence-based integrity checks.

> **Safety and accuracy:** RootGuard is a defensive detector, not a rootkit remover. Unfinished checks report `UNSUPPORTED`; they never claim a clean system when a check has not run. Test only in an isolated Linux VM you own or are authorized to assess.

## Problem statement and objectives

Rootkits may conceal processes, alter kernel-facing structures, replace critical executables, or tamper with loadable kernel modules. RootGuard organizes independent checks and records evidence and coverage.

Objectives: compare process inventories; inspect syscall integrity where safely supported; verify critical-file hashes against trusted baselines; inspect loaded kernel-module metadata; and produce consistent JSON-compatible reports.

## Detection modules

| ID | Module | Responsibility | Scaffold status |
|---|---|---|---|
| M01 | Process List Discrepancy Detection | Compare independent process inventories with /proc | Starter interface; pending |
| M02 | System Call Table Inspection | Inspect syscall-table integrity using kernel-specific supported methods | UNSUPPORTED until backend exists |
| M03 | File Integrity Verification | Compare critical file hashes with trusted baselines | Starter interface; pending |
| M04 | Kernel Module Integrity | Review loaded module inventory and integrity indicators | Starter interface; pending |

## Standard module result

Every module exposes `scan()` and returns `module_id`, `module_name`, UTC `timestamp`, `status`, `findings`, `evidence`, `execution_time_seconds`, `errors`, and `comparison_complete`.

Statuses: `MATCH`, `EXPLAINED`, `REVIEW`, `UNKNOWN`, `UNSUPPORTED`, `ERROR`. `MATCH` is valid only after a complete comparison against a trusted reference.

## Architecture

```text
main.py -> core.scanner -> M01 / M02 / M03 / M04
                     -> core.logger and core.reporter
```

## Team responsibilities

| Member | Module | Feature branch |
|---|---|---|
| Narayan Patel (@Narayan-16) | M01 – Process List Discrepancy Detection | `feature/m01-process-detection` |
| Teammate 2 (username pending) | M02 – System Call Table Inspection | `feature/m02-syscall-inspection` |
| Teammate 3 (username pending) | M03 – File Integrity Verification | `feature/m03-file-integrity` |
| Teammate 4 (username pending) | M04 – Kernel Module Integrity | `feature/m04-kernel-modules` |

## Requirements and installation

Linux (Ubuntu/Debian recommended), Python 3.10+, and Git. Optional kernel-specific helpers may require GCC and matching kernel headers.

```bash
git clone https://github.com/Narayan-16/Rootguard.git
cd Rootguard
git switch develop
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Windows PowerShell: `py -3 -m venv .venv`, then `.\.venv\Scripts\Activate.ps1`. Windows is suitable for Git/docs/unit tests; live detection is Linux-only.

## Usage

```bash
python main.py
python main.py --json reports/rootguard-report.json
```

Starter modules intentionally return `UNSUPPORTED` until implemented. This is not a clean bill of health.

## Directory structure

See [docs/architecture.md](docs/architecture.md).

## Development workflow

Work on the assigned feature branch, synchronize with `develop`, implement the module and synthetic tests, run `python -m unittest discover -s tests -v` and `python -m compileall -q .`, then open a reviewed PR into `develop`. Release via a PR from `develop` to `main`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Testing methodology

CI uses unprivileged synthetic fixtures and unit tests. It does not load kernel modules or inspect live syscall tables. Validate kernel-specific behavior manually in disposable Linux VMs and document kernel version, configuration, permissions, and evidence.

## Technical limitations

- `/proc` and common process tools may rely on the same kernel view; comparing them alone cannot prove a process is hidden. M01 needs an independent enumeration source.
- Syscall symbols/addresses are restricted on many modern kernels; never assume a fixed address.
- File hashes are only as trustworthy as their baseline provenance and protection.
- Module inventory is not proof of module authenticity; kernel lockdown, signing, and distribution configuration affect coverage.
- RootGuard is an educational research project and cannot guarantee detection of every rootkit.

## Future enhancements

Signed trusted baselines, kernel capability detection, independent process enumeration, severity/remediation guidance, broader compatibility testing, and richer report exports.
