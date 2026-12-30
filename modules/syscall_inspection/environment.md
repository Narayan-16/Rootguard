# M02 — Day 2: environment inventory

## Objective

Collect preliminary OS, kernel release, CPU architecture and Python version
before attempting any kernel-specific integrity check. The release string alone
does not prove exact kernel build identity or native ABI and does not validate
a system call table or collector.

## Run locally (Python 3.10+)

From the repository root on Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m modules.syscall_inspection.compatibility
python -m unittest discover -s tests -p 'test_m02_compatibility.py' -v
```

The standalone inventory is not the shared scan() result. It intentionally
reports live_status UNSUPPORTED and live_comparison_performed false until
the necessary kernel-specific evidence and trusted reference are validated.

## Actual development environment validation

Preliminary development run: Debian 13 container, x86_64, Python 3.12.
The inventory completed without reported errors. No kernel addresses or
live table contents were collected. All three synthetic tests passed:

- Linux metadata is collected without claiming live integrity.
- Missing OS release metadata is handled.
- Non-Linux environments are reported unsupported.

This does not satisfy the live comparison acceptance criterion in the SRS.
CentOS Stream 10 and Ubuntu 24.04 LTS disposable VM validation remains pending.

## Next task

Use the target VMs to identify exact kernel builds and document the native ABI,
table role and safe read-only evidence feasibility with the mentor. Keep the
shared scaffold integration coordinated with the team.
