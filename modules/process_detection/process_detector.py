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

def get_proc_processes():

    print("\n[*] Collecting processes using /proc...")

    # Create an empty set
    proc_pids = set()

    # Read all entries inside /proc
    for entry in os.listdir("/proc"):

        # Select only numeric directories
        if entry.isdigit():

            proc_pids.add(int(entry))

    # Verify that the scanner can see itself
    if os.getpid() not in proc_pids:
        raise RuntimeError("Scanner PID missing from /proc")

    print("[+] Total PROC processes:", len(proc_pids))

    return proc_pids


# ============================================================
# 5. PROCESS DISCREPANCY DETECTION
# ============================================================

def compare_processes(before, ps_pids, after):

    print("\n[*] Comparing process lists...")

    # PIDs present in both /proc observations
    both_proc = before & after

    # PIDs missing from ps
    missing_in_ps = both_proc - ps_pids

    # PIDs present only in ps
    only_in_ps = ps_pids - (before | after)

    # PIDs that appeared or disappeared
    changed = before ^ after

    # Common PIDs across all three observations
    common = both_proc & ps_pids

    print("\n" + "=" * 55)
    print("              DETECTION RESULTS")
    print("=" * 55)

    print("Common processes :", len(common))
    print("Missing in ps    :", sorted(missing_in_ps))
    print("Only in ps       :", sorted(only_in_ps))
    print("Changed PIDs     :", sorted(changed))

    if missing_in_ps or only_in_ps or changed:

        print("\n[UNKNOWN] Further verification required")

    else:

        print("\n[MATCH] Observed PID lists agree")


# ============================================================
# 6. MAIN FUNCTION
# ============================================================

def main():

    system_information()

    print("\n[+] Process Detection Module Initialized")

    # Check operating system
    if platform.system() != "Linux":

        print("[ERROR] Linux environment required")
        return 1

    try:

        # First /proc observation
        before = get_proc_processes()

        # Collect processes using ps
        ps_pids = get_ps_processes()

        # Second /proc observation
        after = get_proc_processes()

        # Compare all observations
        compare_processes(before, ps_pids, after)

        print("\n[+] Scan completed successfully")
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