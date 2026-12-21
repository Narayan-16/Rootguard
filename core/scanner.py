"""Central module orchestrator."""
from modules.process_detection import scan as scan_processes
from modules.syscall_inspection import scan as scan_syscalls
from modules.file_integrity import scan as scan_files
from modules.kernel_modules import scan as scan_kernel_modules

MODULE_SCANS = (scan_processes, scan_syscalls, scan_files, scan_kernel_modules)


def run_all() -> dict:
    """Run each module independently and aggregate structured results."""
    results = []
    for scan in MODULE_SCANS:
        try:
            results.append(scan())
        except Exception as exc:  # isolate module failures
            results.append({
                "module_id": "UNKNOWN",
                "module_name": scan.__module__,
                "status": "ERROR",
                "findings": [],
                "evidence": {},
                "execution_time_seconds": 0.0,
                "errors": [f"{type(exc).__name__}: {exc}"],
                "comparison_complete": False,
            })
    return {
        "project": "RootGuard",
        "schema_version": "1.0",
        "modules": results,
        "summary": {
            "module_count": len(results),
            "comparison_complete_count": sum(bool(item.get("comparison_complete")) for item in results),
        },
    }
