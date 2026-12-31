# M02 Task 3.4 — Kernel dispatch and table scope

## Source review

The upstream x86-64 implementation forms a generated switch for syscall
dispatch, while maintaining table information for tracing. See the source
at the pinned revision below and the upstream change identifier:

- https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/b3438e5ca785565a65ef231bc03cd5a05c3be5c7/arch/x86/entry/syscall_64.c
- https://github.com/torvalds/linux/commit/1e3ad78334a69b36e107232e337f9d693dcc9df2

This does not establish the behavior of the actual target distribution kernel.
Inspect the exact package-matched source, applicable configuration, build
identity and native ABI before recording the table role. Vendor backports can
make version-based assumptions unreliable.

## Reusable scope helper

`dispatch_scope.py` defines ACTIVE_DISPATCH, TRACING_METADATA and UNKNOWN.
Its describe_scope() function accepts a role from a future independently
validated exact-build source review. The boolean review input is an assertion,
not proof of provenance. A missing review forces UNKNOWN. Even a reviewed
role does not prove table integrity, handler-code integrity or the complete
execution path. The helper is not a collector, an automatic source analyzer,
or a complete scan() implementation.

Run:

```bash
python3 -m modules.syscall_inspection.dispatch_scope
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
```

Actual development result: table role UNKNOWN, exact build review false,
role established false, live comparison and execution path integrity false.
15 M02 test methods passed in the Linux container, including five scope tests.

## Target VM review checklist (pending)

- Record exact running kernel and matching package/build identity.
- Obtain matching distribution source and debug information.
- Identify native ABI and source-defined mapping.
- Review architecture-specific kernel entry and dispatch logic.
- Establish the role of the measured table for that build.
- Record source revision, configuration, evidence and reviewer.
- If unresolved, keep UNKNOWN and do not claim a supported comparison.

Next: KASLR-aware comparison concepts, then target kernel feasibility.
