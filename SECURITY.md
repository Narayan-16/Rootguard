# Security Policy

RootGuard is a defensive educational project. Use it only on systems you own or are explicitly authorized to assess.

## Reporting a vulnerability

Do not publish exploit details, credentials, private host data, or unredacted sensitive logs in public issues. Contact the repository maintainer privately through GitHub's repository security reporting feature if enabled, or request a private contact channel from the maintainer.

## Safe development

- Test kernel-facing code only in disposable virtual machines.
- CI must remain unprivileged and use synthetic fixtures.
- Never commit passwords, API tokens, private keys, or production logs.
- Treat hash baselines as trusted security assets; document their provenance and protect them from unauthorized modification.
- RootGuard is not a remediation tool and must not automatically modify kernel state.
