# M02 — CentOS Stream 10 validation and build preflight

## Existing VM evidence (31 December 2026)

User-provided terminal screenshots show the following; these are not remotely
attested measurements:

| Item | Observed |
| --- | --- |
| OS | CentOS Stream 10 (Coughlan) |
| Running release | 6.12.0-267.el10.x86_64 |
| Architecture | x86_64 |
| Kernel version | #1 SMP PREEMPT_DYNAMIC Thu Sep 10 11:41:14 UTC 2026 |
| Python | 3.12.14 |
| Git | 2.52.0 |
| Branch | feature/m02-syscall-inspection |
| M02 unit tests | 34 passed in 0.265 seconds |

The screenshots do not include a commit SHA; the exact tested checkout
has not been independently attested. Passing tests demonstrate the
educational and synthetic workflows, not live kernel integrity.

## New read-only preflight

From the updated repository root, using an ordinary account where possible:

```bash
python3 -m modules.syscall_inspection.vm_preflight
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
```

The preflight adds the kernel version, Python process pointer width,
installed RPM ownership of the expected running-release boot image path,
and the source RPM name. These are package database queries, not reads of
the boot image or kernel memory. Pointer width alone does not establish
native syscall ABI; installed package metadata alone does not attest the
running image. Errors are explicit, and live status remains UNSUPPORTED.

Development validation: all 39 M02 tests (including five new preflight
tests) pass in the Debian development container. The CLI was also run there
and correctly reported the RPM inventory unavailable. The new tests mock
RPM responses; actual CentOS RPM results are still pending.

## Source review status

- Distribution source repository:
  https://gitlab.com/redhat/centos-stream/src/kernel/centos-stream-10
- Vendor packaging repository:
  https://gitlab.com/redhat/centos-stream/rpms/kernel
- CentOS source documentation:
  https://docs.centos.org/centos-stream-docs/sources/

The vendor repository was identified, but the exact installed build's source
could not be retrieved and inspected during this task. Do not infer dispatch
role solely from the kernel release or upstream implementation. Confirm the
source RPM and exact matching revision, applicable configuration and native ABI
through the approved provenance review. Table role remains UNKNOWN.

## Outstanding acceptance gates

1. Run the updated preflight and unit suite on the CentOS VM.
2. Verify exact distribution build provenance and review dispatch scope.
3. Agree with the mentor on an authorized read-only evidence source and
   independent trusted reference for that exact build.
4. Validate a live comparison without weakening kernel safeguards;
   repeat compatibility testing on Ubuntu and coordinate team integration.

No live comparison or trusted baseline has been created by this task.
