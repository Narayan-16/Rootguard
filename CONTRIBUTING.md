# Contributing to RootGuard

Thanks for contributing. Keep module work isolated, evidence-based, and reviewable. Do not claim detection success unless the check was actually performed.

## Prerequisites

Install Git and Python 3.10+. On Windows, use Git Bash or PowerShell. Detection code itself targets Linux.

## Clone

```bash
git clone https://github.com/Narayan-16/Rootguard.git
cd Rootguard
```

## Choose and switch to your assigned branch

```bash
git fetch origin --prune
git switch feature/m01-process-detection
```

Replace the branch with your assigned branch. If it is not present locally, use `git switch --track origin/feature/your-branch`.

## Synchronize with develop

```bash
git fetch origin
git switch develop
git pull --ff-only origin develop
git switch feature/your-branch
git merge develop
```

Resolve conflicts carefully; do not overwrite another member's implementation. After resolving, run tests before committing.

## Make and commit changes

```bash
git status
git add modules/your_module tests/
git diff --cached
git commit -m "feat(M01): implement process inventory comparison"
```

Use your module ID in commit messages (M01–M04).

## Push

```bash
git push -u origin feature/your-branch
```

Later pushes can use `git push`.

## Create a pull request

Open https://github.com/Narayan-16/Rootguard/compare and select your feature branch as the head and `develop` as the base. Describe the implementation, evidence sources, supported kernels, limitations, and tests. Link the related issue. Do not target `main` for routine module work.

## Merge conflict resolution

```bash
git fetch origin
git switch feature/your-branch
git merge origin/develop
# Edit conflicted files; remove conflict markers.
git status
python -m unittest discover -s tests -v
git add <resolved-files>
git commit
git push
```

If a merge is already in progress, do not start another. Use `git merge --abort` only if you need to safely return to the pre-merge state. Ask the maintainer before resolving conflicts in shared interfaces.

## Windows notes

PowerShell:
```powershell
git clone https://github.com/Narayan-16/Rootguard.git
cd Rootguard
git fetch origin
git switch develop
git pull --ff-only origin develop
git switch feature/m01-process-detection
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m unittest discover -s tests -v
```

Git Bash uses the Linux-style commands above. Windows can be used for Git, Python unit tests, and documentation; Linux is required for live system inspection.

## Module contract

Each module must export `scan()` and return the fields documented in `docs/architecture.md`. Use only the six defined statuses. Include evidence and errors; set `comparison_complete` accurately. Never return `MATCH` when a check was skipped or unsupported.

## Pull request checklist

- [ ] PR targets `develop`.
- [ ] Only relevant module/shared files changed.
- [ ] Unit tests added/updated using synthetic fixtures.
- [ ] No privileged live-kernel operation in CI.
- [ ] Evidence, limitations, and supported environment documented.
- [ ] No secrets, tokens, private keys, or sensitive host data committed.
