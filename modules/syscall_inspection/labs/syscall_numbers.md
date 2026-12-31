# M02 Task 3.2 — Syscall numbers and ABI

## Objective

Observe syscall identifiers in installed Linux user-space API headers, and
understand why the native ABI must match the trusted reference. This is a
small educational example, not a table collector or a verified baseline.

## Reproduce

From the repository root, using Python 3.10+:

```bash
python3 -m modules.syscall_inspection.labs.syscall_numbers \
  /usr/include/x86_64-linux-gnu/asm/unistd_64.h \
  /usr/include/x86_64-linux-gnu/asm/unistd_32.h
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
```

Header locations vary by distribution. Supply the corresponding installed
native x86-64 and i386 UAPI header paths. The parser intentionally accepts
only the five selected plain decimal definitions. It does not evaluate
arbitrary C preprocessor expressions. Arguments designate the intended ABI;
the parser does not authenticate the origin of arbitrary input files.

## Actual result

Observed in installed headers in the Debian 13 development container:

| Service | x86-64 | i386 |
| --- | ---: | ---: |
| read | 0 | 3 |
| write | 1 | 4 |
| close | 3 | 6 |
| getpid | 39 | 20 |
| openat | 257 | 295 |

Eight M02 tests passed, including four additional tests covering extraction,
missing definitions, duplicate selected names, and duplicate selected numbers.

## Theory

An application binary interface specifies binary-level conventions such as
system call numbering, argument representation and calling conventions. The
same numeric system call identifier can mean different operations for
different ABIs. A system call number is neither a file descriptor nor a
kernel address.

Installed UAPI headers expose numeric definitions for compiling user-space
programs. They are not observations of kernel function pointers or the
running kernel's actual table entries; their version and provenance may
differ from the running kernel. They do not prove that 32-bit execution is
available. Therefore they are educational material only, not a trusted
reference or live integrity evidence. The actual measured table role,
native ABI and exact kernel build must still be validated.

Next: study the source-defined syscall table and actual dispatch distinction.
