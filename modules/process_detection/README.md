# M01 · Process list discrepancy detection

**RootGuard · M01 v0.4, Section 2** · C-DAC PGCP-ITISS · Narayan Patel · Based on Section 1 (`2c6444a`)

M01 checks for persistent disagreements between the processes reported by Linux `ps` and the process records that the scanner can read. It identifies each process by **PID and start ticks**. A persistent finding asks an analyst to investigate. A scan alone cannot establish whether a rootkit is present.

**Changes in Section 2** · The team scanner can call [`scan()`](#integration) to get a Python dictionary. The command line still prints progress and saves a standalone JSON report. Both paths use the same checks and classification rules.

**Changes in Section 1** · Each pass with `--probe-pids` now starts by checking the numeric paths again. The previous version reused the list from a single sweep. A process that started after the scanner passed its PID could therefore go unnoticed in every pass.

For example, suppose PID 4 is unused in pass 1. In passes 2 and 3 the direct reads identify the same process, while both ordinary lists omit it. M01 now records two direct observations and returns `UNKNOWN`. Three observations of the same identity under the same rule are required for `REVIEW`. An ordinary run without `--probe-pids` skips all three sweeps.

[Run the module](#run-the-module) · [Interpret a result](#interpret-a-result) · [Algorithm](#algorithm) · [Integration](#integration) · [Test cases](#test-cases) · [Viva questions](#viva-questions)

## Run the module

Use Linux or Ubuntu under WSL 2. The project uses the Python standard library, readable `/proc` entries and the procps version of `ps` in `/usr/bin` or `/bin`. Use Python 3.11 or later to run the included tests.

From Windows PowerShell, open Ubuntu in the repository. If you are already in a Linux terminal at the repository root, skip this block.

```powershell
Set-Location "$HOME\Rootguard"
wsl -d Ubuntu
```

Check the environment in Ubuntu. The last command confirms that you are in the repository root.

```bash
python3 --version
ps --version
test -r /proc/self/stat && echo "Process records are readable"
test -f modules/process_detection/process_detector.py && echo "M01 found"
```

If Ubuntu is missing the required tools, install them once with `sudo apt update` followed by `sudo apt install python3 procps`. Run the scan as your normal user.

```bash
python3 -B modules/process_detection/process_detector.py
echo $?
```

Read the final verdict and the path printed next to `[+] Report location:`. The second command shows the scan's exit code. Run it immediately after the scan.

### Direct PID checks

Run a full sweep in Ubuntu. The first command displays the kernel's exclusive PID limit. The scanner makes three discovery sweeps, one at the start of each pass. At `pid_max = 4194304` this means 12,582,909 discovery attempts. Allow extra time for the full scan.

```bash
cat /proc/sys/kernel/pid_max
python3 -B modules/process_detection/process_detector.py --probe-pids
echo $?
```

For a quick demonstration, restrict direct lookups to PID 1 through 4096. This limit applies only to direct discovery. The two usual listings still cover all PIDs visible to them.

```bash
python3 -B modules/process_detection/process_detector.py --probe-pids --probe-limit 4096
```

When this bound omits part of the kernel range, a scan without persistent findings returns `UNKNOWN` even if all observed PIDs agree. A repeated discrepancy inside the tested range can still yield `REVIEW` with `comparison_complete` set to false. Use `--help` for the command syntax. Invalid options exit with code 2 before a scan runs.

## Interpret a result

The exit code describes execution. The JSON field `scan_status` describes the observation.

| Status | Exit | Meaning | Suggested action |
|---|---:|---|---|
| `MATCH` | 0 | All enabled observations agreed with no recorded gaps. | Record the result with its scope and timestamp. |
| `REVIEW` | 0 | The same identity met the same discrepancy rule in all three passes. | Inspect its PID, start ticks and observations before drawing a conclusion. |
| `UNKNOWN` | 0 | A temporary finding, uncertain PID, read issue or partial range left gaps. | Read `passes` and `errors`, then repeat under comparable conditions. |
| `ERROR` | 1 | A required collection or comparison step failed. | Check the failure reason and the last attempted stage. Preserve earlier evidence. |
| `UNSUPPORTED` | 1 | The scanner ran outside Linux. | Run it in Linux or Ubuntu under WSL. |

**Always check `comparison_complete`.** A persistent discrepancy for one PID and a read error for another produce `REVIEW` with `comparison_complete: false`. The review finding remains visible. If saving the file fails, the program exits with code 1 and a report may be unavailable.

### Baseline WSL run with v0.2

On 25 December 2026, the module ran in Ubuntu on WSL 2 with kernel `6.18.33.2-microsoft-standard-WSL2`, x86-64 and Python 3.14.4.

| Pass | First `/proc` | `ps` after helper removal | Second `/proc` | Stable | Matched |
|---|---:|---:|---:|---:|---:|
| 1 | 43 | 43 | 43 | 43 | 43 |
| 2 | 43 | 43 | 43 | 43 | 43 |
| 3 | 51 | 51 | 51 | 51 | 51 |

All three passes completed. The scanner reported **MATCH**, exit code **0**, zero discrepancies, zero uncertain PIDs and zero collection errors.

Why did the count increase to 51 while `new_pids` stayed empty? The scanner compares the two `/proc` samples **within each pass**. A process already present at the start of pass 3 can remain stable throughout that pass. The counts alone cannot identify which processes changed between passes.

## Algorithm

```mermaid
flowchart TD
    A{"Direct mode?"} -->|Yes| B["Discover leaders for this pass"]
    A -->|No| C["Read first proc snapshot"]
    B --> C
    C --> D["Recheck unlisted leaders if enabled"]
    D --> E["Run and validate ps"]
    E --> F["Read second proc snapshot"]
    F --> G["Recheck qualifying leaders if enabled"]
    G --> H["Compare identities and count each kind separately"]
    H --> I{"Three passes complete?"}
    I -->|No| J["Wait 0.5 seconds"]
    J --> A
    I -->|Yes| K["Classify results and write JSON"]
```

### Discovery in direct mode

1. Read `pid_max` and try `/proc/<pid>/status` for numbers from 1 to `pid_max - 1`, or through a smaller requested bound. Repeat at the start of every pass and record each range separately. Recheck the kernel limit after the final comparison.
2. Check that `Pid` is the requested number and `Tgid` equals `Pid`. This excludes worker threads whose numeric paths can be opened even when the threads do not appear in an ordinary directory listing.
3. An unused numeric path is expected. A denied or malformed record leaves a coverage gap. The scanner aborts after 64 recorded direct read issues or an unexpected I/O failure. If the scanner's PID is in range, discovery must find it.
4. Discovery supplies candidates only. A finding requires stable identities in the verification passes below. A fatal collector error stops the scan and preserves evidence from earlier completed passes when the report can be saved.

### One pass

1. Read a mapping from PID to start ticks. Field 22 of `/proc/<pid>/stat` measures time since boot in clock ticks. The parser skips the process name through its last closing parenthesis. The next token is field 3, so field 22 is at index 19.
2. Run `ps -e -o pid=` with a five-second timeout. Check the return code, diagnostics and PID format. Require the scanner and the helper to appear. Remove only the temporary helper from the list.
3. Read the second mapping. A PID is stable when both readings succeeded and its start ticks agree. A PID with different ticks may have been reused. A read failure takes priority over an apparent start or exit.
4. For each stable PID absent from `ps`, count its `(pid, start_ticks)` pair once. Track new, disappeared, reused, unreadable and `ps`-only PID observations separately.

### What counts as a discrepancy?

| Rule | Evidence required within one pass |
|---|---|
| Listed but absent from `ps` | Both `/proc` listings contain a readable, stable identity that `ps` omits. |
| Direct only | A discovered process is absent from both `/proc` listings and `ps`. Its direct status and stat reads confirm the same process leader and start ticks before and after `ps`. A PID listed with a read error is excluded. |

A process that exits, becomes a thread or changes start ticks during the direct rechecks is uncertain. The scanner keeps the two types of observation separate. For example, one direct-only occurrence plus two listed omissions for the same identity yields `UNKNOWN`.

### Across three passes

A candidate becomes persistent only when the **same pair** satisfies the **same rule** in all three passes. The following rows use synthetic examples. Each listed pair is stable within its pass and missing from `ps`. A dash means there was no missing candidate.

| Pass 1 | Pass 2 | Pass 3 | Result if all other observations agree |
|---|---|---|---|
| — | — | — | `MATCH` |
| (202, 2000) | — | — | `UNKNOWN`, one temporary identity |
| (202, 2000) | (202, 9000) | (202, 9000) | `UNKNOWN`, two identities with counts 1 and 2 |
| (202, 2000) | (202, 2000) | (202, 2000) | `REVIEW`, one persistent identity |

A failed second pass leaves one completed pass. The first observation remains in the report, and the overall status becomes `ERROR`. The threshold stays at three.

### Source guide

The numbered sections below refer to [process_detector.py](./process_detector.py).

| Section | Function or class | Responsibility |
|---|---|---|
| 1 | `TOTAL_PASSES`, `SCAN_INTERVAL`, `PS_TIMEOUT` | Three passes, 0.5 seconds between passes, 5 seconds per helper. |
| 2 | `system_information()` | Print the environment and start time with a UTC offset. |
| 3 | `get_ps_processes()` | Return validated PIDs. Stop and reap the helper on timeout. |
| 4A | `get_start_ticks(pid)` | Read and validate the PID and start ticks in a binary stat record. |
| 4B | `get_proc_identities()` | Return readable identities and per-PID issues. Require the scanner to be visible. |
| 4C | `read_pid_max()`, `is_process_leader()` | Validate the upper boundary and identify process leaders. |
| 4C | `probe_pids()`, `direct_identities()` | Refresh the numeric paths for each pass and verify selected identities around its `ps` call. |
| 4C | `record_probe_issue()` | Record the PID, failure stage and reason, and bound error accumulation. |
| 5A | `compare_processes()` | Return missing identities and uncertain PID numbers. Optionally record pass details. |
| 5B | `ScanEvidence` | Retain counts, uncertain PIDs, errors and pass records across the run. |
| 5B | `multiple_pass_verification()` | Collect both snapshots around each `ps` invocation and aggregate evidence. |
| 6A | `save_report()` | Write a temporary file in the report directory, then publish the completed JSON. |
| 6A | `_build_report()` | Build the result in memory and determine status and completeness. |
| 6B | `_run_scan()` | Check the platform, gather observations and classify candidates. |
| 6C | `scan()` | Return one module result for the central scanner without printing or saving. |
| 6D | `main()` | Save the standalone report, print the summary and return the execution code. |
| 7 | `__main__` | Parse the optional probe flags and return the execution code. |

## Integration

### Use M01 from the central scanner

Run this example from the project root in Ubuntu. Only the caller prints the output.

```python
from modules.process_detection import scan

result = scan()
print(result["module_id"], result["status"])
print("Comparison complete", result["comparison_complete"])
print("Completed passes", result["evidence"]["summary"]["completed_passes"])
```

The package exports `scan` in [__init__.py](./__init__.py). An import starts no scan. Each call creates fresh evidence. M01 returns a dictionary that the controller can include in its combined JSON report. It leaves the terminal, report directory and database to the caller.

| Call | Checks performed |
|---|---|
| `scan()` | Three ordinary passes with `ps` and the two surrounding procfs observations. No numeric sweep. |
| `scan(probe=True)` | Also sweep the current PID range in each pass. This can take several minutes. |
| `scan(probe=True, probe_limit=1000)` | Limit each sweep to PIDs up to 1000 inclusive. A shortened range leaves coverage incomplete. |

Use a Boolean for `probe` and a positive integer for `probe_limit`. A limit requires `probe=True`. Invalid arguments raise `TypeError` or `ValueError` before acquiring any observations. An unsupported operating system returns `UNSUPPORTED`. A failed collector returns `ERROR` with any earlier observations retained.

| Team result field | Meaning |
|---|---|
| `module_id`, `module_name` | `M01` and the module name. |
| `timestamp`, `execution_time_seconds` | ISO 8601 UTC report time and elapsed seconds measured with a monotonic clock. |
| `status`, `comparison_complete` | The same verdict and coverage flag as the standalone report. `REVIEW` can accompany incomplete coverage. |
| `findings`, `errors` | Lists of observations and structured collection issues, including PID and reason for each issue. |
| `evidence` | Environment, observation scope, summary, uncertain processes, pass records, `direct_probe_requested` and any `direct_probe` details. |

The central scanner calls `scan()` without arguments. Its default result describes the ordinary checks only. A `MATCH` covers the views sampled in the caller's Linux environment. All checks share the same procfs trust boundary.

**Team merge note** · The `chore/project-scaffold` branch has a starter M01 that always returns `UNSUPPORTED`. Keep the implemented detector when integrating those branches. Replace the starter assertion in `tests/test_process.py` with a simulated unsupported platform case, covered here by `TestM01Scan.test_unsupported_platform`. The interface matches the scaffold's module fields and works before the shared `core` package is present.

### Use M01 as a standalone command

Run M01 from the repository root. Read the exact path printed by the current invocation. The filename follows `reports/M01_Report_*.json`. A failed write or a concurrent scan can make a directory-wide search for the newest file misleading.

### Standalone JSON fields

| Field | Type and meaning |
|---|---|
| `project`, `module_id`, `module_name` | Strings identifying RootGuard and module `M01`. |
| `timestamp` | ISO 8601 report generation time including the UTC offset. |
| `operating_system`, `kernel_version`, `architecture` | Environment strings for the current scan. |
| `scan_status`, `comparison_complete` | Overall status string and a separate Boolean coverage flag. |
| `summary` | Requested and completed passes, persistent and temporary identity counts, distinct uncertain PIDs and the number of recorded collection issues. |
| `findings` | Objects with `pid`, `start_ticks`, `occurrences` and an identity-level `status` of `REVIEW` or `UNKNOWN`. |
| `uncertain_processes` | Sorted list of distinct uncertain PID numbers across passes. |
| `errors` | Each issue contains `pid` and `reason`. A scan-wide issue uses JSON `null` for the PID. |
| `passes` | One record per attempted pass. A failed pass may lack later fields. Inspect `stage` before reading comparison data. |

**Additional fields in direct mode**

| Field | Meaning |
|---|---|
| `direct_probe` | Records the requested limit, initial range, final PID limit when available, stage and coverage. `attempted` counts discovery attempts across all sweeps, excluding rechecks. `leaders_found` sums sightings, so the same PID can contribute once per sweep. `read_issues` includes discovery and verification issues. |
| `direct_probe.sweeps[]` | Per-pass range, discovery attempts, leaders, read issues and completion. A bounded sweep can finish with incomplete range coverage. |
| `passes[].direct_only` | Pairs of PID and start ticks that satisfied the direct-only rule in the pass. |
| `passes[].direct_uncertain_pids` | PID numbers whose direct checks could not confirm a stable leader. |
| `findings[].direct_only_occurrences` | Number of direct-only observations of this identity. |
| `findings[].listed_missing_ps_occurrences` | Number of listed omissions of this identity. |

`occurrences` is the sum of both counts. Read the finding's `status` instead of inferring persistence from the sum. `coverage_scope` is `sampled_pid_ranges`. `coverage_complete` requires three full sweeps, no direct read issues and a stable observed PID limit. It does not guarantee continuous monitoring. `comparison_complete` also includes uncertainty from the other checks. A failed scan can omit later fields.

The pass stage starts with `discovery` in direct mode and advances through `proc_before`, optionally `direct_before`, `ps`, `proc_after`, optionally `direct_after`, `comparison` and `complete`. A completed record includes `matched`, `stable`, `new_pids`, `disappeared_pids`, `possible_pid_reuse`, `missing_in_ps`, `only_in_ps`, `unreadable_pids`, `errors_before` and `errors_after`.

## Test cases

Run all four M01 suites from the repository root in Ubuntu. The tests use simulated observations, including a synthetic process missing from both lists. Test reports stay in temporary directories.

```bash
python3 -B -m unittest discover -s tests -p 'test_*.py' -bv
```

**Section 2 verification** · 66 tests passed in a Linux environment with Python 3.12.16. The 13 interface tests cover the public import, result format, failure handling, direct lookups, output isolation and agreement with the command line. To run just these tests, use the following command.

```bash
python3 -B -m unittest discover -s tests -p 'test_m01_scan.py' -bv
```

**Section 1 verification** · 53 tests passed on Linux with Python 3.12.16. The suite includes eight new timing and reporting tests. The existing direct tests now expect a sweep in each pass. To see how the scanner handles a late process, run the synthetic test below.

```bash
python3 -B tests/test_m01_probe.py TestM01Probe.test_late_pid_is_seen_on_passes_two_and_three -v
```

The simulated scan should show two direct observations, one temporary discrepancy and `UNKNOWN`. The test should end in `OK`. In a separate Linux check, a limit of 4,096 produced 12,288 discovery attempts and `UNKNOWN`. The full sweep across three passes took about 42 seconds for 12,582,909 attempts on that test host. Timings and observations vary by host.

**Historical v0.3 verification** · 45 tests passed on Linux with Python 3.12.16, comprising the original 12, 13 review tests and 20 direct-probe tests. On 28 December 2026, one Linux validation run produced the following results. The times depend on the workload and system.

| Mode | Direct paths attempted | Observed verdict | Elapsed time |
|---|---:|---|---:|
| Ordinary scan | 0 | `MATCH` | 1.1 s |
| Limit 4096 | 4,096 | `UNKNOWN` | 1.2 s |
| Full sweep | 4,194,303 | `MATCH` | 12.6 s |
| Simulated PID 202 missing from both listings | 202 synthetic paths | `REVIEW` | Part of automated tests |

The historical WSL result above is for v0.2. The simulated checks exercise specific cases and do not establish an accuracy rate for detecting malware.

<details>
<summary>Original suite · 12 passed</summary>

Test file · [test_process_detector.py](../../tests/test_process_detector.py)

| Test | Expected behavior | Result |
|---|---|---|
| `test_start_ticks_with_tricky_process_name` | Extract field 22 despite spaces and a closing parenthesis in the name. | Pass |
| `test_permission_error_keeps_readable_process` | Keep a readable identity and record the denied read. | Pass |
| `test_ps_timeout_stops_only_the_mock_helper` | Stop the simulated helper, collect its output and raise a timeout error. | Pass |
| `test_pid_reused_within_one_pass` | Mark a changed identity as uncertain. | Pass |
| `test_new_pid` | Treat a PID first seen in the second snapshot as uncertain. | Pass |
| `test_disappeared_pid` | Treat a PID absent from the second snapshot as uncertain. | Pass |
| `test_seen_only_by_ps` | Separate a PID visible only in `ps` from stable omissions. | Pass |
| `test_match_when_all_views_agree` | Write a complete MATCH report with no findings. | Pass |
| `test_review_for_three_misses` | Write one REVIEW finding with three occurrences. | Pass |
| `test_unknown_for_one_miss` | Write an incomplete UNKNOWN report with one temporary finding. | Pass |
| `test_unknown_on_collection_error` | Preserve the issue in the JSON and report UNKNOWN. | Pass |
| `test_pid_reused_between_passes_is_not_persistent` | Keep the two identities separate across passes. | Pass |

</details>

<details>
<summary>Review suite · 13 passed</summary>

Test file · [test_m01_review.py](../../tests/test_m01_review.py)

| Test | Expected behavior | Result |
|---|---|---|
| `test_excludes_only_helper` | Retain the scanner and all other valid PIDs. | Pass |
| `test_rejects_malformed_and_duplicate_pids` | Reject malformed text, zero and duplicates. | Pass |
| `test_rejects_missing_helper_or_scanner` | Stop when the snapshot lacks a required process. | Pass |
| `test_nonzero_exit_or_diagnostic_invalidates_ps` | Treat command failure or diagnostics as invalid evidence. | Pass |
| `test_rejects_mismatched_or_incomplete_stat` | Reject a wrong PID or a truncated record. | Pass |
| `test_start_ticks_must_be_unsigned_decimal` | Accept decimal ticks including zero and reject malformed values. | Pass |
| `test_missing_scanner_in_proc_stops_the_scan` | Record ERROR before calling `ps`. | Pass |
| `test_malformed_ps_cannot_produce_a_match` | Return ERROR when `ps` supplies a malformed PID. | Pass |
| `test_failure_on_pass_two_keeps_earlier_observations` | Preserve the first pass without declaring persistence. | Pass |
| `test_unreadable_pid_is_not_reported_as_new` | Treat a failed read separately from process creation. | Pass |
| `test_review_and_incomplete_coverage_can_coexist` | Keep REVIEW and set completeness to false. | Pass |
| `test_unsupported_system_skips_both_collectors` | Return UNSUPPORTED without launching the collectors. | Pass |
| `test_interrupted_write_cleans_up_temporary_file` | Remove a partial file and report a write error. | Pass |

</details>

<details>
<summary>Direct lookup suite · 28 passed</summary>

Test file · [test_m01_probe.py](../../tests/test_m01_probe.py)

| Test | Expected behavior | Result |
|---|---|---|
| `test_leader_and_thread_have_different_meanings` | Use Tgid and Pid to exclude non-leader threads. | Pass |
| `test_malformed_or_mismatched_status_is_rejected` | Reject missing, mismatched or invalid status fields. | Pass |
| `test_invalid_kernel_boundary_is_rejected` | Reject impossible or malformed PID limits. | Pass |
| `test_default_scan_skips_direct_lookup` | Keep direct lookups disabled in the standard scan. | Pass |
| `test_pid_max_exclusive_and_three_discovery_sweeps` | Stop below pid_max and cover the numeric range in all three passes. | Pass |
| `test_direct_only_identity_seen_three_times_needs_review` | Require three direct observations of one identity for REVIEW. | Pass |
| `test_short_range_cannot_claim_full_match` | Prevent MATCH when a bounded sweep leaves a gap. | Pass |
| `test_partial_range_can_still_report_positive_evidence` | Keep a persistent finding visible despite the range limit. | Pass |
| `test_pid_reuse_during_a_pass_is_uncertain` | Mark changed start ticks within a pass as uncertain. | Pass |
| `test_pid_reuse_across_passes_splits_evidence` | Separate two identities that reused a PID between passes. | Pass |
| `test_exit_after_discovery_cannot_become_a_finding` | Treat an exit after discovery as uncertainty. | Pass |
| `test_seen_by_ps_is_not_direct_only` | Exclude a PID visible to ps from direct-only findings. | Pass |
| `test_listed_but_unreadable_is_not_direct_only` | Keep failed reads separate from missing listings. | Pass |
| `test_two_kinds_of_omission_are_not_pooled` | Do not pool different discrepancy types into one persistent finding. | Pass |
| `test_permission_denied_is_recorded` | Record the affected PID and flag the incomplete scan. | Pass |
| `test_missing_scanner_is_a_collection_failure` | Report ERROR when the scanner itself is missing in range. | Pass |
| `test_pid_max_change_removes_full_coverage` | Withdraw complete coverage if the kernel limit changes. | Pass |
| `test_unexpected_io_error_is_reported` | Return ERROR when the numeric lookup encounters unexpected I/O failures. | Pass |
| `test_repeated_access_failures_stop_early` | Stop excessive failed lookups and preserve the error evidence. | Pass |
| `test_late_pid_is_seen_on_passes_two_and_three` | Record two observations for a PID first seen in pass 2. | Pass |
| `test_pid_first_seen_on_last_pass` | Record one observation for a PID first seen in pass 3. | Pass |
| `test_candidate_set_is_rebuilt_when_pid_exits` | Retain prior evidence and drop stale candidates. | Pass |
| `test_short_sweeps_keep_per_pass_counts` | Record totals and bounds for each limited sweep. | Pass |
| `test_middle_pass_permission_issue_is_retained` | Keep the read error when a later pass succeeds. | Pass |
| `test_pid_max_change_then_restore_is_incomplete` | Detect an observed limit change even when it later returns to its initial value. | Pass |
| `test_later_discovery_error_keeps_completed_pass` | Preserve earlier findings when discovery fails in pass 2. | Pass |
| `test_error_budget_applies_across_sweeps` | Count direct read issues across the scan. | Pass |
| `test_direct_pid_202_end_to_end` | Run the synthetic PID 202 example through parsing, three passes and JSON verification. | Pass |

</details>

<details>
<summary>Section 2 · 13 scanner interface tests</summary>

Test file · [test_m01_scan.py](../../tests/test_m01_scan.py)

| Test | Expected behavior | Result |
|---|---|---|
| `test_package_import_is_quiet` | Import the callable without a scan or report. | Pass |
| `test_zero_argument_contract` | Return all nine fields, a UTC timestamp and elapsed time from the ordinary scan. | Pass |
| `test_caller_output_is_preserved` | Leave other code's output visible. | Pass |
| `test_independent_calls_have_fresh_evidence` | Keep results isolated across calls. | Pass |
| `test_review_with_incomplete_evidence` | Retain a persistent finding even when another PID cannot be read. | Pass |
| `test_temporary_omission_is_unknown` | Treat one omission as inconclusive. | Pass |
| `test_uncertain_pid_is_preserved` | Carry an uncertain PID into the team result. | Pass |
| `test_failed_pass_keeps_m01_identity` | Return M01, the failed stage and earlier evidence on error. | Pass |
| `test_unsupported_platform` | Skip both collectors on a simulated non-Linux system. | Pass |
| `test_direct_scan_exposes_three_sweeps` | Return sweep coverage and a synthetic direct-only finding. | Pass |
| `test_partial_range_prevents_match` | Keep incomplete numeric coverage visible. | Pass |
| `test_invalid_options_skip_collection` | Reject invalid options before checking processes. | Pass |
| `test_cli_and_api_agree` | Preserve the same evidence and verdict in the two output formats. | Pass |

</details>

## Troubleshooting

| Symptom | Check first |
|---|---|
| Fewer than 66 M01 tests | Confirm that `test_process_detector.py`, `test_m01_review.py`, `test_m01_probe.py` and `test_m01_scan.py` are under `tests/`. Use discovery to run all four. |
| `ps` failed | Check `ps --version` and `ls -l /usr/bin/ps /bin/ps` inside Ubuntu. M01 searches those two directories. |
| Report could not be saved | Check free space and write access to the repository’s `reports/` folder. Do not reuse a previous report. |
| Repeated UNKNOWN results | Compare the affected PID numbers with the read errors and the before/after observations. Repeat under a quieter workload. |

## Limits and next steps

- **Shared visibility.** Linux `ps` reads procfs. All three checks depend on the same kernel. If both enumeration and numeric lookups omit the same process, M01 can still miss it. The user's access, the procfs mount and the PID namespace limit coverage. Under WSL the result applies to the visible Linux environment. A MATCH cannot rule out a rootkit or assess the Windows host.
- **Timing.** The observations occur sequentially. Short-lived processes can appear between them. A new PID can be observed on a later sweep if it remains readable. A process that runs only between checks or starts after its final check can still go unseen. Clock ticks reduce PID reuse ambiguity but have finite resolution. A single disappearance alone does not establish why a process became unavailable.
- **Cost.** Three completed passes require six `/proc` enumerations, three helper processes and two half-second waits. Each of the three optional sweeps adds work proportional to the PID range, even on a quiet machine. The five-second timeout applies only to each ps invocation.
- **Future work.** Validate all four modules together in the team scanner. Exercise the scanner in Ubuntu and CentOS Stream 10 guests under VirtualBox with different visibility settings and workloads. Measure runtime and rates of inconclusive results before adjusting the default timing.

## Viva questions

**What changed in v0.3?** The scanner can open numeric paths even if the ordinary directory listing omits them. Three stable direct-only observations give an analyst a reason to investigate. Direct reads still rely on Linux procfs.

**How do I demonstrate the new feature in class?** Run the following test. It models a readable process with PID 202 and start ticks 2000. Both ordinary lists omit it. The expected finding shows `Direct only: 3` and `REVIEW`. The final unittest result should be `OK` because the test expected that finding.

```bash
python3 -B tests/test_m01_probe.py TestM01Probe.test_direct_pid_202_end_to_end -v
```

**Why is the detector's own PID useful?** It is a known process that should still be running when both collectors take their readings. An absent scanner makes the observation unreliable.

**How do you convert start ticks to seconds?** Divide the ticks by `os.sysconf("SC_CLK_TCK")`. For example, 206173 ticks at 100 ticks per second means the process started 2061.73 seconds after boot.

**Why does a REVIEW return exit code 0?** The scanner completed its work and produced a finding. The team controller reads the verdict and completeness flag to decide what to show.

**How can I compare that with the original detection rule?** Run the synthetic three-miss case from the repository root. The test supplies PID 202 with start ticks 2000, omits it from all three simulated `ps` lists and checks the saved JSON.

```bash
python3 -B tests/test_process_detector.py TestProcessDetector.test_review_for_three_misses -v
```

## Linux references

- [ps(1) · process selection and use of procfs](https://man7.org/linux/man-pages/man1/ps.1.html)
- [proc_pid_stat(5) · PID, name and process start time](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)
- [proc(5) · visibility settings including hidepid](https://man7.org/linux/man-pages/man5/proc.5.html)
- [proc_pid_status(5) · Pid and Tgid](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [proc_pid_task(5) · numeric thread paths](https://man7.org/linux/man-pages/man5/proc_pid_task.5.html)
- [proc_sys_kernel(5) · pid_max](https://man7.org/linux/man-pages/man5/proc_sys_kernel.5.html)
