# ============================================================
# PROJECT     : ROOTGUARD - LINUX ROOTKIT DETECTION SYSTEM
# MODULE      : M01 - PROCESS LIST DISCREPANCY DETECTION
# DEVELOPER   : NARAYAN PATEL
# COURSE      : C-DAC PGCP-ITISS
# VERSION     : 0.1
# LANGUAGE    : PYTHON 3
# ============================================================
# ============================================================
# 1. IMPORT REQUIRED LIBRARIES
# ============================================================

import os
import platform
import subprocess
from datetime import datetime
import time
from collections import Counter
import json
from pathlib import Path
# ============================================================
# 2. SYSTEM INFORMATION
# ============================================================

def system_information():

    print("=" * 55)
    print("      ROOTGUARD - PROCESS DETECTION MODULE")
    print("=" * 55)

    print("Operating System :", platform.system())
    print("OS Release       :", platform.release())
    print("Architecture     :", platform.machine())
    print("Python Version   :", platform.python_version())
    print("Scan Time        :", datetime.now())

    print("=" * 55)

 # ============================================================
# 3. PROCESS COLLECTION USING PS COMMAND
# ============================================================

def get_ps_processes():

    print("\n[*] Collecting processes using ps...")

    with subprocess.Popen(
        ["ps", "-e", "-o", "pid="],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    ) as helper:

        try:
            output, errors = helper.communicate(timeout=5)

        except subprocess.TimeoutExpired:
            helper.kill()
            helper.communicate()
            raise RuntimeError("ps command timed out")

        if helper.returncode != 0 or errors.strip():
            raise RuntimeError(errors.strip() or "ps failed")

        ps_pids = set()

        for pid in output.split():
            ps_pids.add(int(pid))

        # Exclude our own temporary ps collector
        if helper.pid not in ps_pids:
            raise RuntimeError("Unexpected ps output")

        ps_pids.remove(helper.pid)

        print("[+] Total PS processes:", len(ps_pids))

        return ps_pids
    # ============================================================
# 4A. PROCESS START TIME EXTRACTION
# ============================================================

def get_start_ticks(pid):

    # Construct the process stat file path
    stat_path = f"/proc/{pid}/stat"

    # Open and read the stat file
    with open(stat_path, "rb") as file:

        data = file.read()

    # Locate the last closing parenthesis of the process name
    closing_bracket = data.rfind(b")")

    # Validate the process record
    if closing_bracket == -1:

        raise ValueError("Invalid process stat format")

    # Extract fields after the process name
    fields = data[closing_bracket + 1:].split()

    # Validate the number of available fields
    if len(fields) < 20:

        raise ValueError("Incomplete process stat data")

    # Extract field 22 - process start time
    start_ticks = int(fields[19])

    return start_ticks
# ============================================================
# 4B. PROCESS IDENTITY COLLECTION USING /PROC
# ============================================================

def get_proc_identities():

    print("\n[*] Collecting process identities...")

    # Dictionary to store PID and start time
    proc_processes = {}

    # List to store collection problems
    collection_errors = []

    # Read all entries from /proc
    for entry in os.listdir("/proc"):

        # Ignore non-numeric entries
        if not entry.isdigit():
            continue

        # Convert PID into integer
        pid = int(entry)

        try:

            # Retrieve process start time
            start_ticks = get_start_ticks(pid)

            # Store PID and start time
            proc_processes[pid] = start_ticks

        except FileNotFoundError:

            collection_errors.append({
                "pid": pid,
                "reason": "Process record disappeared"
            })

        except PermissionError:

            collection_errors.append({
                "pid": pid,
                "reason": "Permission denied"
            })

        except (ValueError, OSError) as error:

            collection_errors.append({
                "pid": pid,
                "reason": str(error)
            })

    # Verify scanner visibility
    if os.getpid() not in proc_processes:

        raise RuntimeError(
            "Scanner identity unavailable in /proc"
        )

    # Display collection summary
    print("[+] Process identities collected:",
          len(proc_processes))

    print("[+] Collection issues:",
          len(collection_errors))

    return proc_processes, collection_errors
# ============================================================
# 4C. PROCESS COLLECTION USING /PROC FILESYSTEM
# ============================================================

# ============================================================
# 5A. IDENTITY-AWARE PROCESS COMPARISON
# ============================================================

def compare_processes(before, ps_pids, after):

    print("\n[*] Comparing process identities...")

    # Extract PID numbers from dictionaries
    before_pids = set(before.keys())
    after_pids = set(after.keys())

    # Find common PID numbers
    common_pids = before_pids & after_pids

    # Initialize empty sets
    stable_pids = set()
    reused_pids = set()

    # Compare start times
    for pid in common_pids:

        if before[pid] == after[pid]:

            stable_pids.add(pid)

        else:

            reused_pids.add(pid)

    # Newly observed processes
    new_pids = after_pids - before_pids

    # Processes no longer observed
    disappeared_pids = before_pids - after_pids

    # Stable processes missing from ps
    missing_in_ps = stable_pids - ps_pids

    # Processes visible only in ps
    only_in_ps = ps_pids - (before_pids | after_pids)

    # Successfully matched processes
    matched_pids = stable_pids & ps_pids

    # Store discrepancy candidates
    candidates = set()

    for pid in missing_in_ps:

        candidates.add((pid, before[pid]))

    # Combine uncertain observations
    uncertain = (
        reused_pids
        | new_pids
        | disappeared_pids
        | only_in_ps
    )

    # Display results
    print("\n" + "=" * 55)
    print("           PROCESS COMPARISON RESULTS")
    print("=" * 55)

    print("Matched processes  :", len(matched_pids))
    print("Stable processes   :", len(stable_pids))
    print("New PIDs           :", sorted(new_pids))
    print("Disappeared PIDs   :", sorted(disappeared_pids))
    print("Possible PID reuse :", sorted(reused_pids))
    print("Missing in PS      :", sorted(missing_in_ps))
    print("Only in PS         :", sorted(only_in_ps))

    return candidates, uncertain
# ============================================================
# 5B. MULTIPLE-PASS VERIFICATION
# ============================================================

def multiple_pass_verification():

    # Scanner configuration
    total_passes = 3
    scan_interval = 0.5

    # Count repeated discrepancy candidates
    discrepancy_counter = Counter()

    # Store uncertain observations and errors
    all_uncertain = set()
    all_errors = []

    print("\n[*] Starting multiple-pass verification")

    # Execute scanning passes
    for scan_number in range(1, total_passes + 1):

        print("\n" + "=" * 55)
        print(f"              SCAN PASS {scan_number}/{total_passes}")
        print("=" * 55)

        # First process identity collection
        before, errors_before = get_proc_identities()

        # Collect PS process list
        ps_pids = get_ps_processes()

        # Second process identity collection
        after, errors_after = get_proc_identities()

        # Compare process identities
        candidates, uncertain = compare_processes(
            before,
            ps_pids,
            after
        )

        # Count repeated discrepancy candidates
        discrepancy_counter.update(candidates)

        # Store uncertain PIDs
        all_uncertain.update(uncertain)

        # Store collection errors
        all_errors.extend(errors_before)
        all_errors.extend(errors_after)

        # Wait before starting the next pass
        if scan_number < total_passes:

            print("\n[*] Waiting for next scan...")

            time.sleep(scan_interval)

    # Return collected evidence
    return (
        discrepancy_counter,
        all_uncertain,
        all_errors,
        total_passes
    )
# ============================================================
# 6A. JSON REPORT GENERATION
# ============================================================

def generate_json_report(
    persistent,
    temporary,
    all_uncertain,
    all_errors,
    total_passes,
    discrepancy_counter
):

    print("\n[*] Generating JSON report...")

    # Determine overall scan status
    if persistent:
        status = "REVIEW"

    elif temporary or all_uncertain or all_errors:
        status = "UNKNOWN"

    else:
        status = "MATCH"

    # Record report generation time
    timestamp = datetime.now().astimezone()

    # Store detailed discrepancy findings
    findings = []

    for identity, count in discrepancy_counter.items():

        pid, start_ticks = identity

        findings.append({
            "pid": pid,
            "start_ticks": start_ticks,
            "occurrences": count,
            "status": (
                "REVIEW"
                if identity in persistent
                else "UNKNOWN"
            )
        })

    # Create report dictionary
    report = {

        "project": "RootGuard",

        "module_id": "M01",

        "module_name": "Process List Discrepancy Detection",

        "timestamp": timestamp.isoformat(),

        "operating_system": platform.system(),

        "kernel_version": platform.release(),

        "architecture": platform.machine(),

        "scan_status": status,

        "comparison_complete": not bool(
            temporary or all_uncertain or all_errors
        ),

        "summary": {

            "total_passes": total_passes,

            "persistent_discrepancies": len(persistent),

            "temporary_discrepancies": len(temporary),

            "uncertain_pids": len(all_uncertain),

            "collection_errors": len(all_errors)
        },

        "findings": findings,

        "uncertain_processes": sorted(all_uncertain),

        "errors": all_errors
    }

    # Locate the project's reports directory
    report_directory = (
        Path(__file__).resolve().parents[2] / "reports"
    )

    # Create the directory if missing
    report_directory.mkdir(parents=True, exist_ok=True)

    # Generate a unique report filename
    filename = timestamp.strftime(
        "M01_Report_%Y%m%d_%H%M%S_%f.json"
    )

    report_path = report_directory / filename

    # Save the JSON report
    with open(report_path, "x", encoding="utf-8") as file:

        json.dump(report, file, indent=4)

    print("[+] JSON report generated successfully")
    print("[+] Report location:", report_path)

    return report


# ============================================================
# 6B. MAIN FUNCTION AND FINAL CLASSIFICATION
# ============================================================

def main():

    system_information()

    print("\n[+] Process Detection Module Initialized")

    if platform.system() != "Linux":

        print("[ERROR] Linux environment required")
        return 1

    try:

        # Execute multiple scanning passes
        (
            discrepancy_counter,
            all_uncertain,
            all_errors,
            total_passes
        ) = multiple_pass_verification()

        # Store persistent and temporary discrepancies
        persistent = set()
        temporary = set()

        # Classify discrepancy candidates
        for identity, count in discrepancy_counter.items():

            if count == total_passes:

                persistent.add(identity)

            else:

                temporary.add(identity)

        # Final scan report
        print("\n" + "=" * 55)
        print("              FINAL SCAN SUMMARY")
        print("=" * 55)

        print("Total scanning passes      :", total_passes)
        print("Persistent discrepancies   :", len(persistent))
        print("Temporary discrepancies    :", len(temporary))
        print("Uncertain PIDs             :", len(all_uncertain))
        print("Collection errors          :", len(all_errors))

        # Display persistent findings
        if persistent:

            print("\n[REVIEW] Persistent discrepancies detected")

            for pid, ticks in sorted(persistent):

                print("\nPID         :", pid)
                print("Start ticks :", ticks)
                print("Occurrences :", discrepancy_counter[(pid, ticks)])

        # Display incomplete observations separately
        if temporary or all_uncertain or all_errors:

            print("\n[UNKNOWN] Some observations need verification")

        # Report matching observations
        if not (
            persistent
            or temporary
            or all_uncertain
            or all_errors
        ):

            print("\n[MATCH] All observed identities consistent")

        # Display collection errors
        if all_errors:

            print("\n[*] Collection issues:")

            for error in all_errors:

                print(error)

               # Generate and save JSON report
        generate_json_report(
            persistent,
            temporary,
            all_uncertain,
            all_errors,
            total_passes,
            discrepancy_counter
        )

        print("\n[+] Multiple-pass scan completed")

        return 0

    except (OSError, RuntimeError,
            ValueError, subprocess.SubprocessError) as error:

        print("[ERROR]", error)

        return 1

# ============================================================
# 7. PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":
    raise SystemExit(main())