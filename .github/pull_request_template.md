## Summary

Describe the change and its module (M01–M04).

## Evidence and limitations

- Evidence sources:
- Supported OS/kernel versions:
- Known limitations:

## Validation

- [ ] `python -m compileall -q .`
- [ ] `python -m unittest discover -s tests -v`
- [ ] No privileged live-kernel operations in CI
- [ ] No secrets or sensitive host data committed
- [ ] PR targets `develop` (release PRs only target `main`)
