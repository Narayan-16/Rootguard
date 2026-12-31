# M02 — System Call Table Inspection

**Owner:** @yogesh-84 • **Tracking:** [Issue #3](https://github.com/Narayan-16/Rootguard/issues/3)

## Objective and scope

Implement a defensive, read-only comparison of actual live system call table entries against an independently approved reference for the exact Linux kernel build, architecture and native ABI. Normalize addresses for KASLR, order by syscall number, compare canonical SHA-256 digests and individual entries, and identify differences. A difference is evidence for review, not proof of a rootkit. A matching table does not establish integrity of the active syscall dispatch path.

This is a planning document (29 December 2026). No live inspection, baseline, or detection result is verified yet.

## Architecture

```text
Kernel identity and capability validation
                 |
    Approved live evidence + trusted reference
                 |
      Normalize and order entries
                 |
       Compare entries and SHA-256
                 |
      Findings, coverage and limitations
                 |
      Shared RootGuard scan() result
```

Planned files (aligned with the team's existing scaffold):
- `modules/syscall_inspection/__init__.py`: export `scan()`.
- `modules/syscall_inspection/syscall_checker.py`: module orchestration and shared result contract.
- `modules/syscall_inspection/compatibility.py`: kernel build, architecture, ABI, table role, supported backend checks.
- `modules/syscall_inspection/models.py`: typed internal data structures.
- `modules/syscall_inspection/reference.py`: versioned reference schema, provenance, validation.
- `modules/syscall_inspection/collector.py`: interface to a validated read-only evidence source (method pending feasibility review).
- `modules/syscall_inspection/integrity.py`: deterministic ordering, address normalization, digest and per-entry comparison.
- `tests/test_syscall.py` and M02-specific synthetic fixtures: deterministic unit tests.

The starter package and shared result helper already exist on `chore/project-scaffold`, not on this branch or `develop` at planning time. Coordinate its integration with the maintainer rather than duplicating shared files. Keep work on the assigned branch; final PR targets `develop`.

## Roadmap

| Stage | Deliverable | SRS mapping |
| --- | --- | --- |
| 01 | Repository setup, architecture, roadmap | Project planning |
| 02 | Disposable Linux VMs; collect OS/kernel/architecture and Python metadata; study syscall lifecycle, ABI, table versus dispatch, KASLR | FR-8 |
| 03 | Confirm exact kernel build identity, table role, access restrictions, independently approved reference and supported read-only live mechanism; document compatibility matrix | FR-8, FR-11 |
| 04 | Adopt shared `scan()` contract; design data models and fail-closed starter | FR-8 |
| 05 | Validate reference schema and provenance; define normalized entry encoding and SHA-256 | FR-12 |
| 06 | Implement approved collector and detect incomplete or invalid evidence | FR-11 |
| 07 | Compare normalized entries and digests; classify differences without exposing raw addresses | FR-12 |
| 08 | Unit tests: equal/reordered/changed entries, missing/malformed references, unsupported build, incomplete/denied evidence, normalization, errors | FR-8, FR-11, FR-12 |
| 09 | Document reproducible actual live verification on at least one supported build; test CentOS Stream 10 and Ubuntu 24.04 LTS; record runtime and false warnings, count inconclusive cases separately | AC-4, NFR-8 |
| 10 | Integrate common reporting/history with team, document limitations, prepare demo/viva, submit reviewed PR | Shared requirements |

## Result contract and acceptance

Use shared statuses `MATCH`, `EXPLAINED`, `REVIEW`, `UNKNOWN`, `UNSUPPORTED`, `ERROR`. Return the shared fields for module ID/name, timestamp, status, findings, evidence, elapsed time, errors and comparison completeness. Report unsupported, missing, or incomplete evidence honestly; never return MATCH for a skipped or partial comparison. Keep simulated and live observations distinct. Synthetic tests alone cannot satisfy AC-4.

Record evidence provenance, exact build identity, native ABI, measured table role and limitations. Do not publish raw kernel addresses, sensitive host data, or private trusted references. Do not change live kernel memory, disable security controls, or use real rootkits to test discrepancies. CI remains unprivileged and synthetic only.

## First laptop session

From a fresh checkout:
```bash
git clone https://github.com/Narayan-16/Rootguard.git
cd Rootguard
git fetch origin
git switch --track origin/feature/m02-syscall-inspection
git status
```

If the branch already exists locally, use `git switch feature/m02-syscall-inspection` instead. Review and synchronize with `origin/develop` in coordination with the team before coding; avoid changes to teammates' modules.

In each clean Linux VM, record:
```bash
cat /etc/os-release
uname -r
uname -m
uname -v
python3 --version
```
These are preliminary environment observations, not a complete build identity or evidence of live syscall integrity.

**Current status:** Offline comparison, independent reference pin, target readiness, read-only build-ID metadata and synthetic evaluation implemented. 69 development tests passed; the user demonstrated 50 earlier tests and CANDIDATE on CentOS. An isolated scaffold scanner/reporter smoke test passed. See [final_validation.md](final_validation.md) for commands and remaining real-kernel acceptance gates. No live table comparison or trusted actual baseline is verified; full team merge/history integration remains pending.
