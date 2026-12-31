# M02 offline implementation and VM handoff

## Scope

All executable comparisons in this revision are explicitly synthetic.
The public scan() entry point reports UNSUPPORTED until an independently
validated live collector and approved exact-build reference exist. It
never falls back to test data. No actual kernel table entries have been read.

## Files and algorithm

- models.py: immutable identity, reference and observation data models.
- compatibility.py: compare asserted complete synthetic identities and regions.
- reference.py: strict versioned JSON, duplicate-key rejection, normalized
  entries and reference SHA-256 consistency check.
- collector.py: evidence acquisition Protocol and synthetic file adapter.
- normalization.py: subtract independently validated region base and order entries.
- integrity.py: verify identity, coverage, compare entries and digests.
- syscall_checker.py: shared scan() output, isolated synthetic scan() path,
  elapsed timing and fail-closed errors.
- __main__.py: CLI; no external Python libraries required.

The SHA-256 digest covers ordered normalized integer pairs, serialized as
compact ASCII JSON with a format/version prefix. It detects differences in
the canonical entries but does not establish reference provenance or
authenticity. Only public fabricated fixtures are committed.

## Reproduce offline

From the repository root, Python 3.10+:

```bash
python3 -m modules.syscall_inspection
python3 -m modules.syscall_inspection --synthetic-reference tests/fixtures/m02/reference.json --synthetic-observation tests/fixtures/m02/matching.json
python3 -m modules.syscall_inspection --synthetic-reference tests/fixtures/m02/reference.json --synthetic-observation tests/fixtures/m02/changed.json
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
```

Results: default UNSUPPORTED; matching fixture MATCH; changed fixture REVIEW
with syscall number 1. All 34 test methods passed in the development
container. Synthetic comparison completeness is limited to the fixture;
neither live coverage nor handler-code integrity is established.

Invalid schema/digest/region inputs give ERROR, while incompatible identity
or incomplete entry coverage gives UNKNOWN. No real kernel pointers appear
in the report. Do not pass live data to the synthetic collector.

## Real VM work that remains

1. Prepare clean CentOS Stream 10 and Ubuntu 24.04 LTS environments; use
   mentor-approved alternative only if the SRS permits. Take clean snapshots.
2. Record exact kernel package/build, architecture and native ABI; distinguish
   source-defined table role from active dispatch.
3. Validate a read-only inspection mechanism on at least one supported build,
   with independently verified region identity/base/bounds and complete
   entry enumeration. Keep kernel protections enabled and raw addresses local.
4. Prepare independently approved build-pinned reference and provenance
   controls outside the public repository; a stored hash alone is insufficient.
5. Implement the approved live adapter, integrate validation and verify on
   clean reboot cycles; count false warnings and inconclusive outcomes.
6. Coordinate shared scaffold and core scanner/report/history integration with
   teammates; run final acceptance tests and open a PR into develop.

Actual live validation and shared controller integration are not completed.
