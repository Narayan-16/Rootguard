# M02 Task 3.5 — KASLR-aware offset normalization

## Objective

Prepare a pure comparison helper for entries in one independently validated
relocation region. KASLR can relocate kernel text at boot; distinct regions
may have independent relocation. Avoid treating legitimate relocation as a
discrepancy.

## Method and scope

For a validated region with base B and size S, calculate address minus B
for entries inside [B, B+S). Reject empty inputs, duplicate syscall numbers,
non-integer values, invalid unsigned 64-bit ranges and out-of-region entries.
Sort normalized pairs by syscall number for deterministic comparison.

The caller must validate exact build, ABI, table role, reference provenance,
region identity, base and bounds independently for each acquisition. Never
derive a trusted base by forcing the observed entries to match. A single
region model cannot normalize all kernel or module pointers. Out-of-region
data is rejected rather than ignored; future orchestration must report the
reason and not produce MATCH. Complete coverage and reference validity must
be checked separately. This helper does not locate kernel addresses, access
memory, establish live compatibility or calculate SHA-256.

## Reproduce

```bash
python3 -m modules.syscall_inspection.normalization
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
```

Actual synthetic run: reference offsets [(0,100),(1,200),(3,300)] matched
the relocated/reordered observation. A changed offset did not match.
All 22 M02 tests passed (seven new normalization tests and 15 prior tests).

Live kernel evidence, independently verified region mapping and real
reboot validation remain pending until target VM access. Keep any real
kernel addresses and private baselines local.

Reference:
https://docs.kernel.org/6.5/security/self-protection.html#kernel-address-space-layout-randomization-kaslr

Next: target kernel compatibility and validated evidence feasibility.
