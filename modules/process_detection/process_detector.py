# ============================================================
# ROOTGUARD | M01 - PROCESS LIST DISCREPANCY DETECTION
# Narayan Patel | C-DAC PGCP-ITISS | Revision 0.4 (Section 2)
# ============================================================
"""Compare visible Linux PIDs with two /proc identity samples per pass.

Use scan() from the team scanner or run this file for a standalone report.
With --probe-pids, each pass starts with a fresh sweep of numeric paths.
Each sweep samples a range at different times. Short-lived processes can
still go unseen between observations.
All observations depend on the same Linux procfs and visibility policy.
"""

# 1. IMPORTS AND SETTINGS
import argparse
import json
import os
import platform
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

TOTAL_PASSES = 3
SCAN_INTERVAL = 0.5
PS_TIMEOUT = 5
MAX_PROBE_ISSUES = 64


# 2. SYSTEM INFORMATION
def system_information():
    print("=" * 55)
    print("      ROOTGUARD - PROCESS DETECTION MODULE")
    print("=" * 55)
    print("Operating System :", platform.system())
    print("OS Release       :", platform.release())
    print("Architecture     :", platform.machine())
    print("Python Version   :", platform.python_version())
    print("Scan Time        :", datetime.now().astimezone().isoformat())
    print("=" * 55)


# 3. PROCESS COLLECTION USING PS
def get_ps_processes(*, emit=print):
    """Return the PIDs from ps, excluding only our short-lived helper."""
    emit("\n[*] Collecting processes using ps...")
    with subprocess.Popen(
        ["ps", "-e", "-o", "pid="],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="ascii",
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    ) as helper:
        try:
            output, errors = helper.communicate(timeout=PS_TIMEOUT)
        except subprocess.TimeoutExpired as error:
            helper.kill()
            helper.communicate()
            raise RuntimeError("ps command timed out") from error

        if helper.returncode != 0 or errors.strip():
            raise RuntimeError(errors.strip() or f"ps exited with code {helper.returncode}")

        ps_pids = set()
        for line in output.splitlines():
            token = line.strip()
            # int() alone would also accept signed values and underscores.
            if not token.isascii() or not token.isdecimal() or token.startswith("0"):
                raise ValueError("Invalid PID in ps output")
            pid = int(token)
            if pid in ps_pids:
                raise ValueError("Duplicate PID in ps output")
            ps_pids.add(pid)

        # The parent and helper must both be running during this observation.
        if helper.pid not in ps_pids:
            raise RuntimeError("ps did not list its own PID")
        ps_pids.remove(helper.pid)
        if os.getpid() not in ps_pids:
            raise RuntimeError("Scanner missing from ps. Cannot validate this snapshot.")

    emit("[+] Total PS processes:", len(ps_pids))
    return ps_pids


# 4A. PROCESS START TIME EXTRACTION
def get_start_ticks(pid):
    """Read field 22, the process start time in clock ticks since boot."""
    if type(pid) is not int or pid <= 0:
        raise ValueError("Expected a positive integer PID")
    with open(f"/proc/{pid}/stat", "rb") as file:
        data = file.read()

    # The process name in field 2 can include spaces and closing parentheses.
    name_part, separator, tail = data.rpartition(b")")
    if not separator or not name_part.startswith(f"{pid} (".encode("ascii")):
        raise ValueError("Missing process name or mismatched PID in stat")
    fields = tail.split()  # Index 0 is field 3. Index 19 is field 22.
    if not tail.startswith(b" ") or len(fields) < 20 or len(fields[0]) != 1:
        raise ValueError("Incomplete process stat data")
    if not fields[19].isdigit():
        raise ValueError("Invalid process start ticks")
    return int(fields[19])


# 4B. PROCESS IDENTITY COLLECTION USING /PROC
def get_proc_identities(*, emit=print):
    """Keep readable identities and report any per-process failures."""
    emit("\n[*] Collecting process identities...")
    identities = {}
    issues = []
    for entry in os.listdir("/proc"):
        if not entry.isascii() or not entry.isdecimal():
            continue
        pid = int(entry)
        try:
            identities[pid] = get_start_ticks(pid)
        except FileNotFoundError:
            issues.append({"pid": pid, "reason": "Process record disappeared"})
        except PermissionError:
            issues.append({"pid": pid, "reason": "Permission denied"})
        except (ValueError, OSError) as error:
            issues.append({"pid": pid, "reason": str(error)})

    if os.getpid() not in identities:
        raise RuntimeError("Scanner identity unavailable in /proc")
    emit("[+] Process identities collected:", len(identities))
    emit("[+] Collection issues:", len(issues))
    return identities, issues


# 4C. OPTIONAL DIRECT LOOKUPS BY NUMERIC PID
def read_pid_max():
    """Linux allocates PIDs below this exclusive wraparound value."""
    with open("/proc/sys/kernel/pid_max", "rb") as file:
        raw = file.read().strip()
    if not raw.isdigit() or not 2 <= int(raw) <= 2**22:
        raise ValueError("Invalid Linux pid_max")
    return int(raw)


def is_process_leader(pid):
    """A non-leader thread has its own numeric path but a different Tgid."""
    values = {}
    with open(f"/proc/{pid}/status", "rb") as file:
        for line in file:
            key, _, value = line.partition(b":")
            if key not in (b"Tgid", b"Pid"):
                continue
            value = value.strip()
            if key in values or not value.isdigit() or int(value) <= 0:
                raise ValueError("Invalid Pid or Tgid in status")
            values[key] = int(value)
            if len(values) == 2:
                break
    if values.get(b"Pid") != pid or b"Tgid" not in values:
        raise ValueError("Missing Tgid or mismatched Pid in status")
    return values[b"Tgid"] == pid


def record_probe_issue(evidence, pid, stage, error):
    """Bound the error list when the mount denies many reads."""
    info = evidence.probe
    info["read_issues"] += 1
    info["coverage_complete"] = False
    info["sweeps"][-1]["read_issues"] += 1
    evidence.errors.append({"pid": pid, "reason": str(error), "stage": stage})
    if info["read_issues"] >= MAX_PROBE_ISSUES:
        raise RuntimeError("Too many direct lookup issues to continue safely")


def probe_pids(evidence, limit=None, *, emit=print):
    """Discover a fresh set of process leaders for just the current pass."""
    if evidence.probe is None:
        evidence.probe = {
            "requested_limit": limit, "attempted": 0, "leaders_found": 0,
            "read_issues": 0, "coverage_complete": False,
            "coverage_scope": "sampled_pid_ranges", "sweeps": [],
        }
    info = evidence.probe
    info["stage"] = "pid_max"
    if limit is not None and (type(limit) is not int or limit < 1):
        raise ValueError("The inclusive probe limit must be a positive integer")

    # Keep the original boundary and record each sampled range independently.
    maximum = read_pid_max()
    last = maximum - 1 if limit is None else min(limit, maximum - 1)
    if not info["sweeps"]:
        info.update(pid_max_exclusive=maximum, last_pid=last)
    number = len(info["sweeps"]) + 1
    sweep = {
        "pass_number": number, "pid_max_exclusive": maximum, "last_pid": last,
        "attempted": 0, "leaders_found": 0, "read_issues": 0, "completed": False,
    }
    info["sweeps"].append(sweep)
    info["stage"] = "discovery"
    emit(f"[*] Direct PID discovery: 1 through {last} (pass {number})", flush=True)
    leaders = set()
    for pid in range(1, last + 1):
        # Count even the last attempted path if an I/O failure stops this pass.
        sweep["attempted"] = pid
        info["attempted"] += 1
        try:
            if is_process_leader(pid):
                leaders.add(pid)
                sweep["leaders_found"] += 1
                info["leaders_found"] += 1
        except (FileNotFoundError, ProcessLookupError):
            continue  # Most numbers have no live process.
        except (PermissionError, ValueError) as error:
            record_probe_issue(evidence, pid, f"{number}:discovery", error)

    if os.getpid() <= last and os.getpid() not in leaders:
        raise RuntimeError("Direct PID lookup could not validate the scanner")
    sweep["completed"] = True
    info["stage"] = "verification"
    emit(f"[+] Direct discovery found {len(leaders)} process leaders")
    return leaders


def finish_probe(evidence, *, emit=print):
    """Check all sampled ranges. A later success cannot erase an earlier gap."""
    info = evidence.probe
    info["stage"] = "verify_pid_max"
    info["pid_max_at_end"] = read_pid_max()
    initial = info["pid_max_exclusive"]
    sweeps = info["sweeps"]
    changed = (info["pid_max_at_end"] != initial or
               any(item["pid_max_exclusive"] != initial for item in sweeps))
    if changed:
        evidence.errors.append({"pid": None, "reason": "pid_max changed during scan"})
    info["coverage_complete"] = (
        len(sweeps) == TOTAL_PASSES and not changed and not info["read_issues"]
        and all(item["completed"] and item["attempted"] == initial - 1 for item in sweeps)
    )
    info["stage"] = "complete"
    if not info["coverage_complete"]:
        emit("[!] Direct lookup coverage is incomplete. See direct_probe in JSON.")


def direct_identities(pids, evidence, stage):
    """Recheck only relevant paths. An exit or thread transition is uncertain."""
    identities = {}
    for pid in sorted(pids):
        try:
            if is_process_leader(pid):
                identities[pid] = get_start_ticks(pid)
        except (FileNotFoundError, ProcessLookupError):
            continue
        except (PermissionError, ValueError) as error:
            record_probe_issue(evidence, pid, stage, error)
    return identities


# 5A. IDENTITY-AWARE PROCESS COMPARISON
def compare_processes(before, ps_pids, after, *, record=None, emit=print):
    """Return missing (PID, start_ticks) pairs and uncertain PID numbers."""
    emit("\n[*] Comparing process identities...")
    before_pids = set(before)
    after_pids = set(after)
    shared = before_pids & after_pids
    stable = {pid for pid in shared if before[pid] == after[pid]}
    reused = shared - stable

    # A failed read could otherwise look like a process starting or exiting.
    failed = set()
    if record is not None:
        for key in ("errors_before", "errors_after"):
            failed.update(issue["pid"] for issue in record.get(key, []))
    unreadable = failed & (before_pids | after_pids | ps_pids)
    stable -= failed
    reused -= failed
    new = after_pids - before_pids - failed
    disappeared = before_pids - after_pids - failed
    only_ps = ps_pids - before_pids - after_pids - failed
    missing = stable - ps_pids
    candidates = {(pid, before[pid]) for pid in missing}
    uncertain = reused | new | disappeared | only_ps | unreadable

    details = {
        "matched": len(stable & ps_pids),
        "stable": len(stable),
        "new_pids": sorted(new),
        "disappeared_pids": sorted(disappeared),
        "possible_pid_reuse": sorted(reused),
        "missing_in_ps": sorted(missing),
        "only_in_ps": sorted(only_ps),
        "unreadable_pids": sorted(unreadable),
    }
    if record is not None:
        record.update(details)

    emit("Matched processes  :", details["matched"])
    emit("Stable processes   :", details["stable"])
    emit("New PIDs           :", details["new_pids"])
    emit("Disappeared PIDs   :", details["disappeared_pids"])
    emit("Possible PID reuse :", details["possible_pid_reuse"])
    emit("Missing in PS      :", details["missing_in_ps"])
    emit("Only in PS         :", details["only_in_ps"])
    if unreadable:
        emit("Unreadable PIDs    :", details["unreadable_pids"])
    return candidates, uncertain


# 5B. MULTIPLE-PASS VERIFICATION
class ScanEvidence:
    """Keep completed observations even if a later collector fails."""

    def __init__(self):
        self.counts = Counter()
        self.uncertain = set()
        self.errors = []
        self.passes = []
        self.probe = None
        self.direct_counts = Counter()


def multiple_pass_verification(evidence=None, *, probe=False, probe_limit=None, emit=print):
    """Keep v0.2 return values. Pass ScanEvidence to inspect direct_counts."""
    if evidence is None:
        evidence = ScanEvidence()
    if probe_limit is not None and not probe:
        raise ValueError("A probe limit requires direct lookup mode")
    for number in range(1, TOTAL_PASSES + 1):
        emit(f"\n[*] SCAN PASS {number}/{TOTAL_PASSES}")
        record = {"pass_number": number, "stage": "proc_before"}
        evidence.passes.append(record)
        if probe:
            # 5B.1. A PID unused in pass 1 can belong to a new process in pass 2.
            # Refresh the candidates, but count only verified identities below.
            record["stage"] = "discovery"
            leaders = probe_pids(evidence, probe_limit, emit=emit)
            record["stage"] = "proc_before"
        before, errors_before = get_proc_identities(emit=emit)
        record["errors_before"] = errors_before
        evidence.errors.extend(errors_before)

        if probe:
            # A listed but unreadable PID is evidence of a read problem.
            record["stage"] = "direct_before"
            watch = leaders - before.keys() - {x["pid"] for x in errors_before}
            direct_before = direct_identities(watch, evidence, f"{number}:direct_before")

        record["stage"] = "ps"
        ps_pids = get_ps_processes(emit=emit)

        record["stage"] = "proc_after"
        after, errors_after = get_proc_identities(emit=emit)
        record["errors_after"] = errors_after
        evidence.errors.extend(errors_after)

        if probe:
            record["stage"] = "direct_after"
            # Require absence from BOTH listings and from ps in the same pass.
            absent = watch - after.keys() - ps_pids - {x["pid"] for x in errors_after}
            direct_after = direct_identities(absent, evidence, f"{number}:direct_after")
            confirmed = {
                (pid, ticks) for pid, ticks in direct_after.items()
                if direct_before.get(pid) == ticks
            }
            verified = {pid for pid, _ in confirmed}
            ambiguous = absent - verified
            record["direct_only"] = [
                {"pid": pid, "start_ticks": ticks} for pid, ticks in sorted(confirmed)
            ]
            record["direct_uncertain_pids"] = sorted(ambiguous)
            emit("Direct only        :", sorted(verified))
            emit("Direct uncertain   :", sorted(ambiguous))

        record["stage"] = "comparison"
        candidates, uncertain = compare_processes(before, ps_pids, after, record=record, emit=emit)
        if probe:
            evidence.direct_counts.update(confirmed)
            uncertain.update(ambiguous)
        evidence.counts.update(candidates)
        evidence.uncertain.update(uncertain)
        record["stage"] = "complete"
        if number < TOTAL_PASSES:
            time.sleep(SCAN_INTERVAL)

    if probe:
        finish_probe(evidence, emit=emit)
    return evidence.counts, evidence.uncertain, evidence.errors, TOTAL_PASSES


# 6A. CLASSIFICATION AND JSON REPORT GENERATION
def save_report(report, timestamp):
    """Publish a complete JSON file only after the temporary file closes."""
    directory = Path(__file__).resolve().parents[2] / "reports"
    directory.mkdir(parents=True, exist_ok=True)
    prefix = timestamp.strftime("M01_Report_%Y%m%d_%H%M%S_%f_")
    pending = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=directory, prefix=prefix,
            suffix=".tmp", delete=False,
        ) as file:
            pending = Path(file.name)
            json.dump(report, file, indent=4)
            file.write("\n")
        destination = pending.with_suffix(".json")
        pending.replace(destination)
        return destination
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def _build_report(
    persistent, temporary, all_uncertain, all_errors, total_passes,
    discrepancy_counter, *, passes=None, failure_status=None,
    direct_probe=None, direct_counts=None,
):
    """Classify the observations once, without writing to disk."""
    partial_range = direct_probe is not None and not direct_probe["coverage_complete"]
    incomplete = bool(failure_status or temporary or all_uncertain or all_errors or partial_range)
    if failure_status:
        status = failure_status
    elif persistent:
        status = "REVIEW"
    elif incomplete:
        status = "UNKNOWN"
    else:
        status = "MATCH"

    timestamp = datetime.now().astimezone()
    findings = []
    direct_counts = direct_counts or Counter()
    combined = Counter(discrepancy_counter)
    combined.update(direct_counts)
    for identity, count in sorted(combined.items()):
        pid, ticks = identity
        findings.append({
            "pid": pid,
            "start_ticks": ticks,
            "occurrences": count,
            "status": "REVIEW" if identity in persistent else "UNKNOWN",
        })
        if direct_probe is not None:
            findings[-1]["direct_only_occurrences"] = direct_counts.get(identity, 0)
            findings[-1]["listed_missing_ps_occurrences"] = discrepancy_counter.get(identity, 0)

    completed = total_passes if passes is None else sum(
        item["stage"] == "complete" for item in passes
    )
    report = {
        "project": "RootGuard",
        "module_id": "M01",
        "module_name": "Process List Discrepancy Detection",
        "timestamp": timestamp.isoformat(),
        "operating_system": platform.system(),
        "kernel_version": platform.release(),
        "architecture": platform.machine(),
        "scan_status": status,
        "comparison_complete": not incomplete,
        "summary": {
            "total_passes": total_passes,
            "completed_passes": completed,
            "persistent_discrepancies": len(persistent),
            "temporary_discrepancies": len(temporary),
            "uncertain_pids": len(all_uncertain),
            "collection_errors": len(all_errors),
        },
        "findings": findings,
        "uncertain_processes": sorted(all_uncertain),
        "errors": all_errors,
        "passes": passes if passes is not None else [],
    }
    if direct_probe is not None:
        report["direct_probe"] = direct_probe
    return report


# 6B. SHARED SCAN AND CLASSIFICATION
def _run_scan(*, probe, probe_limit, emit):
    """Collect the same observations for both entry points."""
    evidence = ScanEvidence()
    failure_status = None
    if platform.system() != "Linux":
        failure_status = "UNSUPPORTED"
        evidence.errors.append({"pid": None, "reason": "Linux environment required"})
    else:
        try:
            multiple_pass_verification(evidence, probe=probe, probe_limit=probe_limit, emit=emit)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            failure_status = "ERROR"
            if evidence.probe is not None:
                evidence.probe["coverage_complete"] = False
            evidence.errors.append({"pid": None, "reason": str(error)})

    # Always compare counts with the requested number of passes. One successful
    # pass out of three can never establish a persistent discrepancy.
    # Keep different observation types separate. One direct-only sighting
    # plus two ordinary omissions cannot establish three direct-only sightings.
    identities = set(evidence.counts) | set(evidence.direct_counts)
    persistent = {
        key for key in identities
        if max(evidence.counts[key], evidence.direct_counts[key]) == TOTAL_PASSES
    }
    temporary = identities - persistent
    return _build_report(
        persistent, temporary, evidence.uncertain, evidence.errors,
        TOTAL_PASSES, evidence.counts, passes=evidence.passes,
        failure_status=failure_status,
        direct_probe=evidence.probe, direct_counts=evidence.direct_counts,
    )


# 6C. TEAM SCANNER INTERFACE
def _quiet(*args, **kwargs):
    """Ignore M01 progress only. Other modules keep their own output."""


def scan(*, probe: bool = False, probe_limit: int | None = None) -> dict:
    """Return one RootGuard module result, without console output or report files.

    scan() uses the ordinary three passes. Explicitly select probe=True to
    add a numeric PID sweep per pass. A bounded range may leave gaps.
    """
    if type(probe) is not bool:
        raise TypeError("probe must be True or False")
    if probe_limit is not None:
        if not probe or type(probe_limit) is not int or probe_limit < 1:
            raise ValueError("probe_limit needs probe=True and a positive integer")

    start = time.perf_counter()
    report = _run_scan(probe=probe, probe_limit=probe_limit, emit=_quiet)
    elapsed = time.perf_counter() - start

    # Keep the team format available even on branches without core/logger.py.
    evidence = {
        "operating_system": report["operating_system"],
        "kernel_version": report["kernel_version"],
        "architecture": report["architecture"],
        "summary": report["summary"],
        "uncertain_processes": report["uncertain_processes"],
        "passes": report["passes"],
        "direct_probe_requested": probe,
        "scope": "Visible Linux process records. All views rely on procfs.",
    }
    if "direct_probe" in report:
        evidence["direct_probe"] = report["direct_probe"]

    timestamp = datetime.fromisoformat(report["timestamp"]).astimezone(timezone.utc)
    return {
        "module_id": report["module_id"],
        "module_name": report["module_name"],
        "timestamp": timestamp.isoformat(),
        "status": report["scan_status"],
        "findings": report["findings"],
        "evidence": evidence,
        "execution_time_seconds": round(max(0.0, elapsed), 6),
        "errors": report["errors"],
        "comparison_complete": report["comparison_complete"],
    }


# 6D. STANDALONE COMMAND AND FINAL SUMMARY
def main(*, probe=False, probe_limit=None):
    system_information()
    report = _run_scan(probe=probe, probe_limit=probe_limit, emit=print)
    for error in report["errors"]:
        print("[!] Collection issue:", error)
    try:
        path = save_report(report, datetime.fromisoformat(report["timestamp"]))
        print("[+] Report location:", path)
    except (OSError, ValueError, TypeError) as error:
        print("[ERROR] Could not save the M01 report:", error)
        return 1

    print("\n" + "=" * 55)
    print("              FINAL SCAN SUMMARY")
    print("=" * 55)
    summary = report["summary"]
    print("Total scanning passes      :", summary["total_passes"])
    print("Completed passes           :", summary["completed_passes"])
    print("Persistent discrepancies   :", summary["persistent_discrepancies"])
    print("Temporary discrepancies    :", summary["temporary_discrepancies"])
    print("Uncertain PIDs             :", summary["uncertain_pids"])
    print("Collection errors          :", summary["collection_errors"])
    direct = report.get("direct_probe")
    if direct is not None:
        print("Direct PID checks attempted:", direct["attempted"])
        completed = sum(sweep["completed"] for sweep in direct["sweeps"])
        print("Discovery sweeps completed :", completed)
        print("Sampled ranges complete    :", direct["coverage_complete"])
    for item in report["findings"]:
        print(f"PID {item['pid']} | Start ticks {item['start_ticks']} | "
              f"Occurrences {item['occurrences']} | {item['status']}")
        if "direct_only_occurrences" in item:
            print("  Direct only:", item["direct_only_occurrences"],
                  "| Listed but missing from ps:", item["listed_missing_ps_occurrences"])

    status = report["scan_status"]
    messages = {
        "MATCH": "Observed PID lists agree at the sampled times.",
        "REVIEW": "Persistent discrepancies detected. Investigate the listed identities.",
        "UNKNOWN": "Some observations need verification.",
        "ERROR": "Collection failed. See the failed stage in the report.",
        "UNSUPPORTED": "Linux environment required.",
    }
    print(f"[{status}] {messages[status]}")
    if status == "REVIEW" and not report["comparison_complete"]:
        print("[!] Other observations are incomplete. Check the pass details.")
    return 1 if status in {"ERROR", "UNSUPPORTED"} else 0


# 7. PROGRAM ENTRY POINT
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe-pids", action="store_true",
                        help="sweep numeric /proc paths before each pass (may take millions of reads)")
    parser.add_argument("--probe-limit", type=int, metavar="LAST_PID",
                        help="with --probe-pids, stop at this inclusive PID (partial range)")
    args = parser.parse_args()
    if args.probe_limit is not None and (not args.probe_pids or args.probe_limit < 1):
        parser.error("--probe-limit requires --probe-pids and a positive integer")
    raise SystemExit(main(probe=args.probe_pids, probe_limit=args.probe_limit))
