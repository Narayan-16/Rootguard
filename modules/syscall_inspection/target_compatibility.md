# Task 3.6 — Actual kernel compatibility: target readiness

## Scope and acceptance

This task implements read-only package metadata inventory and preliminary
target assessment for the selected x86_64 lab profiles. A CANDIDATE is
eligible for further review; it is not a supported live integrity detector.

| Target | Inventory mechanism | Actual validation |
| --- | --- | --- |
| CentOS Stream 10, x86_64 | RPM boot-image owner and source RPM | User screenshots: CANDIDATE with no errors; 50 tests passed. Exact provenance pending. |
| Ubuntu 24.04, x86_64 | dpkg-query boot-image owner, package version, source name/version | No actual VM result; mocked package-query tests only. |
| Debian 13, x86_64 | Outside selected lab profiles | Development CLI ran and returned OUTSIDE_TARGET. |
| Kali / Windows / other | Outside selected lab profiles | No live support claimed. |

These profiles follow the project's chosen lab targets, not a claim that other
Linux distributions are incapable of running the educational modules.

## Run

From the repository root in a target VM, with Python 3.10+:

```bash
python3 -m modules.syscall_inspection.target_compatibility
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
```

Possible target readiness states:

- OUTSIDE_TARGET: OS/release, architecture or Python process width is outside
  the chosen profile.
- METADATA_INCOMPLETE: target profile matches but required metadata is
  missing or the inventory reported an error.
- CANDIDATE: required metadata exists. This says nothing about integrity,
  exact running binary provenance, or whether the active dispatch is verified.

All three produce UNSUPPORTED for live integrity. No kernel memory or boot
image contents are read. No elevated privileges or security changes are needed
for these package queries. No raw kernel addresses are emitted.

## Exact source work

CentOS vendor source repository:
https://gitlab.com/redhat/centos-stream/src/kernel/centos-stream-10

A vendor CI mirror tag listing contains the release label
kernel-6.12.0-267.el10 (short commit 56f554ff):
https://gitlab.com/redhat/red-hat-ci-tools/kernel/bot-branches/centos-stream/src/kernel/centos-stream-10/-/tags?page=3

This is a source-discovery lead only; the exact source file could not be
retrieved and the installed RPM provenance has not been verified. The table
role remains UNKNOWN. Do not treat the mirror tag or release name as proof.

Ubuntu may package a signed kernel image from a signing-wrapper source
package rather than the original kernel source tree. Record that distinction
and independently match the build before any source-level conclusion.

References:
- https://ubuntu.com/kernel/docs/reference/ubuntu-kernel-source-packaging/
- https://manpages.ubuntu.com/manpages/noble/man1/dpkg-query.1.html

## Test evidence and remaining work

50 M02 tests passed in the Debian development container, including 11 new
tests. Ubuntu and CentOS package behaviors are mocked in these tests.

### CentOS VM validation (user-provided terminal screenshots)

- 50 tests passed in 0.234 seconds.
- Target readiness: CANDIDATE; target reasons and preflight errors empty.
- Running kernel: 6.12.0-267.el10.x86_64; architecture x86_64; Python 3.12.14 (64-bit process).
- Boot-image RPM: kernel-core-6.12.0-267.el10.x86_64.
- Source RPM: kernel-6.12.0-267.el10.src.rpm.
- Exact-build and native ABI verified: false; table role UNKNOWN.
- Live status UNSUPPORTED; no live comparison performed.

These demonstrate the updated metadata inventory and unit suite on CentOS,
not attestation of the running binary or independent confirmation of the tested
commit SHA. Ubuntu VM validation remains pending.

To close actual kernel compatibility acceptance, verify the running binary
and corresponding trusted distribution build/source artifacts; review the
native ABI and table role, and approve the read-only evidence and independent
reference plan with the team. Repeat after kernel updates. Until then, neither
target is live-supported, and the M02 integrity scan remains fail-closed.
