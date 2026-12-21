# Testing

Run locally:

```bash
python -m compileall -q .
python -m unittest discover -s tests -v
```

Current tests verify module contracts and honest reporting of unfinished backends. They do not claim that a rootkit was detected or that the host is clean.

CI runs without root privileges and does not inspect live kernel memory, load modules, or access a real syscall table. Add synthetic fixtures for parsing and comparison logic. Validate kernel-specific behavior in disposable Linux VMs and document the exact kernel release/configuration and evidence.
