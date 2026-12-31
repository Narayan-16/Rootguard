# M02 Task 3.3 — System call table concepts

## Objective

Learn function pointers, indexed tables, dispatch and bounds validation using
an ordinary C user-space program with fictional arithmetic services. This lab
does not read, modify or verify kernel memory, and its service numbers are not
Linux syscall identifiers.

## Execution

From the repository root, use GCC:

```bash
gcc -std=c11 -Wall -Wextra -Werror \
  modules/syscall_inspection/labs/syscall_table.c -o /tmp/m02_syscall_table
/tmp/m02_syscall_table 0
/tmp/m02_syscall_table 1
/tmp/m02_syscall_table 3
/tmp/m02_syscall_table 2
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
```

Actual results in the Linux development container:

- Service 0: add_one(7) = 8.
- Service 1: double(7) = 14.
- Service 3: square(7) = 49.
- Service 2: unmapped, rejected with exit status 2.

All ten M02 test methods passed. The two new C lab tests exercise three
valid services and seven invalid or unmapped inputs. Tests compile into a
temporary directory and skip explicitly if GCC is unavailable.

## Concepts

A C function pointer stores a reference to a callable function. The type
`int (*handler_t)(int)` describes a function that accepts one integer and
returns an integer. Our constant table associates fictional numeric service
identifiers with names and function pointers. The program checks the parsed
index, verifies a handler exists, and invokes it with the fixed input.

A traditional syscall table contains references to kernel handlers indexed by
syscall number. A table entry is not the same as the syscall name or syscall
number. The role of a table must be determined for the exact build under
inspection. The upstream x86-64 source uses a generated switch for dispatch
while retaining syscall table information used for tracing. This is a source
observation about upstream Linux, not verification of the running container or
either target distribution kernel.

For M02, a correct comparison requires an exact kernel build, native ABI,
validated table role, approved reference and safe observed live entries.
Neither this demonstration nor a matching table can establish the integrity
of all active syscall execution paths.

Source reviewed:
- https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscall_64.c
- https://linux.googlesource.com/linux/kernel/git/torvalds/linux/+/refs/heads/master/arch/x86/entry/syscall_64.c

Next: examine the target kernel dispatch architecture and document the table
versus dispatch distinction. Target VM validation remains pending.
