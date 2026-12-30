# M02 Task 3.1 — System call lifecycle lab

## Objective

Understand the user-space/kernel interface through ordinary low-level file
operations. This is an educational exercise, not a system call table integrity
check or a collector for M02.

## Run

From the repository root, with Python 3.10+:

```bash
python3 -m modules.syscall_inspection.labs.syscall_lifecycle
python3 -m unittest discover -s tests -p 'test_m02*.py' -v
```

The program opens the supplied synthetic file read-only, requests up to 128
bytes, writes the returned bytes to stdout, and closes the file descriptor in
a finally block. It prints the actual Python API return values to stderr as JSON.
File descriptor 0 is conventionally stdin, 1 stdout, and 2 stderr. Open file
descriptors are process-local handles, not memory addresses.

## Observed result

Actual run in the Debian 13 development container (x86_64, kernel release 6.18.64):
opened fd 3, requested 128 bytes, read 22 bytes, wrote 22 bytes to fd 1, closed
successfully. The sample content was printed. All four M02 unit tests passed
(three inventory tests plus one lab integration test).

The descriptor value is not guaranteed to be 3 in every environment. A read or
write can return fewer bytes than requested. Library wrappers may invoke more
than one underlying syscall, so Python API calls are not proof of exact syscall
names or syscall counts.

## Pending VM trace

Attempted in the container:

```bash
strace -e trace=openat,read,write,close -s 80 \
  -o /tmp/rootguard-m02-lab.trace \
  python3 -m modules.syscall_inspection.labs.syscall_lifecycle
```

The installed strace returned exit code 1 with PTRACE_TRACEME: Operation not
permitted. No successful trace was collected. Repeat the command inside the
authorized disposable Linux VM when process tracing is available. Do not disable
security restrictions to force tracing. Interpreter startup may create
additional file operations; identify the sample file and corresponding fd.

## Theory and relationship to M02

A system call allows a user-space program to request a kernel service. Library
wrappers usually arrange arguments according to the platform ABI and enter the
kernel; the kernel dispatches the request, performs the service and returns
the result. A syscall number identifies a service within a particular ABI.
A traditional syscall table associates numbers with handler references; the
role of the measured table and actual dispatch mechanism must be verified for
the exact target kernel. Observing a successful file operation neither reveals
table entries nor verifies the dispatch path or rootkit absence.

References:
- https://man7.org/linux/man-pages/man2/syscall.2.html
- https://man7.org/linux/man-pages/man2/syscalls.2.html
- https://docs.python.org/3.12/library/os.html

Next: syscall number mappings, native ABI and exact kernel build feasibility.
