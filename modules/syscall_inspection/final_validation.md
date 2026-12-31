# M02 — Tasks 3.8–3.10 development handoff

## 3.8 Read-only evidence readiness

The default scan and the kernel_evidence CLI read only the exposed Linux
kernel notes metadata when available. The GNU build ID identifies an
observed build candidate; it is not an attestation. The parser accepts
bounded 4-byte-aligned ELF notes, rejects ambiguous or malformed build
IDs and handles unreadable/missing metadata without elevated privileges.
No table entries or kernel addresses are collected, and an observed ID
does not enable a live comparison.

Linux documentation:
https://docs.kernel.org/6.11/admin-guide/abi-stable.html

In the Debian development environment, the CLI returned UNAVAILABLE for
build ID. Actual CentOS evidence collection must be verified on the VM.
The user has previously demonstrated CANDIDATE and 50 passing CentOS
tests, but not the later test suite or independently matched build ID.

## 3.9 Detection evaluation

The evaluation runner operates solely on fabricated fixtures with a pinned
reference. It covers matching, reordered, relocated, changed, multiple
changed, missing, extra, incompatible build, invalid region, duplicate,
malformed and wrong reference pin.

Development run: 12/12 expected outcomes, including 3 matching cases,
2 changed cases and 7 deliberately inconclusive/error cases. False warnings
and missed changes were zero among the five labeled conclusive fixtures.
These are not estimates of real rootkit detection accuracy. One run
measured median processing time approximately 0.26 ms; no live performance
claim is made.

## 3.10 Controller/report integration

M02 exposes the team's zero-argument scan() returning the nine shared
JSON fields. A smoke test in an isolated temporary checkout imported the
actual scanner, logger, reporter and three starter modules from the
chore/project-scaffold branch. With the updated M02 package, run_all()
returned all four module IDs; M02 was UNSUPPORTED, the completeness count
was zero and the JSON report round-trip succeeded. No teammate files were
modified. This is a scaffold compatibility smoke test, not a merged or
full-team implementation/history validation.

The integration contract is covered by a JSON round-trip unit test; actual
team merge and history integration remain for maintainer review.

## Reproduce on CentOS or Ubuntu

Run from the updated repository root:

```bash
python3 -m modules.syscall_inspection.target_compatibility
python3 -m modules.syscall_inspection.kernel_evidence
python3 -m modules.syscall_inspection.evaluation
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
python3 -m modules.syscall_inspection
```

Expected unit suite: 69 tests passed. Expected synthetic evaluation: 12/12.
Expected default live result: UNSUPPORTED with comparison_complete false.

## Remaining live acceptance gates — do not mark complete

1. Match the observed running kernel identity with independently trusted
   exact distribution build artifacts; review native ABI and dispatch scope.
2. Approve read-only table evidence collection and an independent build-pinned
   reference with the project mentor. Do not weaken kernel safeguards.
3. Demonstrate complete live comparison on a supported build, including
   reproducibility across clean reboots, runtime, and separate inconclusive
   outcomes. Test Ubuntu compatibility; do not claim it was VM-validated.
4. Team review/merge and history integration. No real rootkit is required
   for the fabricated discrepancy demonstration.

AC-4 is not achieved. No actual syscall-table addresses or entries have
been read, and no trusted live baseline is established.

## Viva preparation

- Why use an exact-build reference? Kernel release names alone do not prove
  the binary matches, and different builds may use different layouts.
- Why normalize? KASLR changes absolute locations; offsets are comparable
  only within independently established corresponding regions.
- Why hash and compare entries? The digest summarizes normalized entries;
  individual comparisons identify mismatches, with coverage checked first.
- Why is MATCH limited? Even a verified matching table cannot establish that
  syscall handler code or a separate dispatch path is unchanged.
- Why distinguish UNKNOWN, ERROR and UNSUPPORTED? Missing, invalid and
  unimplemented evidence cannot be treated as clean results.
