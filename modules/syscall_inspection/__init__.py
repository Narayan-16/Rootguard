"""RootGuard M02 module with a lazy shared scan entry point."""


def scan() -> dict:
    from .syscall_checker import scan as run_scan
    return run_scan()


__all__ = ["scan"]
