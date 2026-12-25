# ============================================================
# ROOTGUARD | M01 - PROCESS LIST DISCREPANCY DETECTION
# Narayan Patel | C-DAC PGCP-ITISS | Review revision 0.2
# ============================================================
"""Compare visible Linux PIDs with two /proc identity samples per pass.

A completed scan returns 0. Read scan_status and comparison_complete in
the report for the verdict. Both observations depend on the same kernel.
"""

# 1. IMPORTS AND SETTINGS
import json
import os
import platform
import subprocess
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

TOTAL_PASSES = 3
SCAN_INTERVAL = 0.5
PS_TIMEOUT = 5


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
def get_ps_processes():
    """Return the PIDs from ps, excluding only our short-lived helper."""
    print("\n[*] Collecting processes using ps...")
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

    print("[+] Total PS processes:", len(ps_pids))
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
def get_proc_identities():
    """Keep readable identities and report any per-process failures."""
    print("\n[*] Collecting process identities...")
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
    print("[+] Process identities collected:", len(identities))
    print("[+] Collection issues:", len(issues))
    return identities, issues


# 5A. IDENTITY-AWARE PROCESS COMPARISON
def compare_processes(before, ps_pids, after, *, record=None):
    """Return missing (PID, start_ticks) pairs and uncertain PID numbers."""
    print("\n[*] Comparing process identities...")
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

    print("Matched processes  :", details["matched"])
    print("Stable processes   :", details["stable"])
    print("New PIDs           :", details["new_pids"])
    print("Disappeared PIDs   :", details["disappeared_pids"])
    print("Possible PID reuse :", details["possible_pid_reuse"])
    print("Missing in PS      :", details["missing_in_ps"])
    print("Only in PS         :", details["only_in_ps"])
    if unreadable:
        print("Unreadable PIDs    :", details["unreadable_pids"])
    return candidates, uncertain


# 5B. MULTIPLE-PASS VERIFICATION
class ScanEvidence:
    """Keep completed observations even if a later collector fails."""

    def __init__(self):
        self.counts = Counter()
        self.uncertain = set()
        self.errors = []
        self.passes = []


def multiple_pass_verification(evidence=None):
    """Read /proc before and after ps. Keep the original four return values."""
    if evidence is None:
        evidence = ScanEvidence()
    for number in range(1, TOTAL_PASSES + 1):
        print(f"\n[*] SCAN PASS {number}/{TOTAL_PASSES}")
        record = {"pass_number": number, "stage": "proc_before"}
        evidence.passes.append(record)
        before, errors_before = get_proc_identities()
        record["errors_before"] = errors_before
        evidence.errors.extend(errors_before)

        record["stage"] = "ps"
        ps_pids = get_ps_processes()

        record["stage"] = "proc_after"
        after, errors_after = get_proc_identities()
        record["errors_after"] = errors_after
        evidence.errors.extend(errors_after)

        record["stage"] = "comparison"
        candidates, uncertain = compare_processes(before, ps_pids, after, record=record)
        evidence.counts.update(candidates)
        evidence.uncertain.update(uncertain)
        record["stage"] = "complete"
        if number < TOTAL_PASSES:
            time.sleep(SCAN_INTERVAL)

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


def generate_json_report(
    persistent, temporary, all_uncertain, all_errors, total_passes,
    discrepancy_counter, *, passes=None, failure_status=None,
):
    """Use one verdict for the terminal and for the team JSON report."""
    incomplete = bool(failure_status or temporary or all_uncertain or all_errors)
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
    for identity, count in sorted(discrepancy_counter.items()):
        pid, ticks = identity
        findings.append({
            "pid": pid,
            "start_ticks": ticks,
            "occurrences": count,
            "status": "REVIEW" if identity in persistent else "UNKNOWN",
        })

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
    path = save_report(report, timestamp)
    print("[+] Report location:", path)
    return report


# 6B. MAIN FUNCTION AND FINAL SUMMARY
def main():
    system_information()
    evidence = ScanEvidence()
    failure_status = None
    if platform.system() != "Linux":
        failure_status = "UNSUPPORTED"
        evidence.errors.append({"pid": None, "reason": "Linux environment required"})
    else:
        try:
            multiple_pass_verification(evidence)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            failure_status = "ERROR"
            evidence.errors.append({"pid": None, "reason": str(error)})

    # Always compare counts with the requested number of passes. One successful
    # pass out of three can never establish a persistent discrepancy.
    persistent = {
        identity for identity, count in evidence.counts.items() if count == TOTAL_PASSES
    }
    temporary = set(evidence.counts) - persistent
    for error in evidence.errors:
        print("[!] Collection issue:", error)

    try:
        report = generate_json_report(
            persistent, temporary, evidence.uncertain, evidence.errors,
            TOTAL_PASSES, evidence.counts, passes=evidence.passes,
            failure_status=failure_status,
        )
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
    for item in report["findings"]:
        print(f"PID {item['pid']} | Start ticks {item['start_ticks']} | "
              f"Occurrences {item['occurrences']} | {item['status']}")

    status = report["scan_status"]
    messages = {
        "MATCH": "Observed PID lists agree for the current Linux view.",
        "REVIEW": "Persistent discrepancies detected. Investigate the listed identities.",
        "UNKNOWN": "Some observations need verification.",
        "ERROR": "Collection failed. See the failed stage in the report.",
        "UNSUPPORTED": "Linux environment required.",
    }
    print(f"[{status}] {messages[status]}")
    if status == "REVIEW" and not report["comparison_complete"]:
        print("[!] Other observations are incomplete. Check the pass details.")
    return 1 if failure_status else 0


# 7. PROGRAM ENTRY POINT
if __name__ == "__main__":
    raise SystemExit(main())
