# Task 3.7 — Reference baseline validation

## What is implemented

M02 accepts versioned, explicitly synthetic reference files. The original
SHA-256 field covers canonical ordered normalized entry pairs, not the
complete reference document. A new optional independent full-file SHA-256
pin covers every byte, including the identity, reference ID, region and
entry checksum. The file is read once, bounded in size, checked against the
supplied pin, and parsed from the same bytes. Schema and entry validations
still apply, and comparison still requires compatible asserted identities
and matching entry coverage.

The new report field reference_file_pin_verified means only that a caller-
supplied pin matched and the file passed parsing/validation. It does not
establish provenance or signature authenticity. A pin calculated from an
unverified file cannot make that file trustworthy.

## Exercise with the committed fabricated fixture

From the repository root:

```bash
python3 -m modules.syscall_inspection \
  --synthetic-reference tests/fixtures/m02/reference.json \
  --synthetic-observation tests/fixtures/m02/matching.json \
  --reference-sha256 56b68f22f1147297b453ac1205ba95aeff304a806409567226b2987267816796
```

The example pin identifies the exact committed fixture bytes and is only a
demonstration value. Keep the normal Linux checkout line endings; changing
formatting or line endings also changes the file digest.

Expected: MATCH, reference_file_pin_verified true,
reference_authenticity_verified false, live_comparison_performed false.
A wrong pin or invalid schema produces ERROR and no complete comparison.
Legacy unpinned synthetic exercises still work, with the pin flag false.
The production scan() remains UNSUPPORTED and never uses synthetic data.

## Trusted live baseline acceptance gates (not yet satisfied)

- Obtain a reference through a separately authorized trusted build source.
- Record exact build provenance and the applicable native ABI, table role,
  scope/coverage and independent review decisions.
- Establish how integrity and authenticity of the approved artifacts will
  be checked, how approval is controlled, and how a newer kernel invalidates
  a stale reference. Store approved reference material separately from test
  fixtures; do not publish raw live kernel data.
- Never approve a baseline just because it was captured on a VM or has a
  matching self-reported checksum. Do not substitute this fixture for a
  validated real-kernel reference.

Current target metadata: CentOS Stream 10, 6.12.0-267.el10.x86_64.
The VM preflight succeeded, but exact build, ABI and table role review are
still pending. No trusted live reference has been generated or approved.

## Testing

```bash
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
```

59 tests passed in the development environment (9 new). New tests include
matching and absent pins, metadata modification, modified entries with
recomputed checksum, malformed/wrong pins, mode rejection, serialized byte
changes, single-read validation and invalid CLI use. Actual updated CentOS
test run and Ubuntu VM validation remain pending.
