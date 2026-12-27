"""Fail safely if Git is about to record obvious private paths.

This is a *path-based* safety guard, NOT a content secret scanner.
It inspects both staged additions and already-tracked paths.
"""
from __future__ import annotations

import os
from pathlib import PurePosixPath
import subprocess
import sys

PRIVATE_DIRS = frozenset({
    '.venv', 'venv', '.env', '__pycache__', '.pytest_cache', '.mypy_cache',
    'assessments', 'reports', 'evidence', 'proof_bundles', 'proof-bundles',
    'verification_exports', 'verification-exports', 'dist', 'build',
    'secrets', 'private_keys', '.remeditrace-backups',
})
SECRET_SUFFIXES = ('.pem', '.key', '.p12', '.pfx', '.kdbx')


def sensitive_reason(path: str) -> str | None:
    """Find obvious private/generated filenames; false negatives remain possible."""
    parts = PurePosixPath(path.replace('\\', '/')).parts
    if not parts:
        return 'empty path'
    normalized = [part.lower() for part in parts]
    for part in normalized[:-1]:
        if part in PRIVATE_DIRS:
            return f'private/generated directory: {part}'
    name = normalized[-1]
    if name in PRIVATE_DIRS:
        return f'private/generated name: {name}'
    if name == '.env' or (name.startswith('.env.') and name != '.env.example'):
        return 'environment or credential file'
    if name.endswith(SECRET_SUFFIXES):
        return 'potential private key/credential container'
    if name.endswith(('.bak', '.backup', '.log', '.swp', '.swo', '.pyc', '.pyo')):
        return 'backup, log, or generated cache'
    if name.endswith('~') or name.endswith('_backup.py') or ('_before_' in name and name.endswith('.py')):
        return 'development backup or temporary file'
    if len(parts) == 1 and name.endswith(('.zip', '.pdf')):
        return 'root-level package or report'
    if name.startswith('assessment-') and name.endswith(('.json', '.json.sha256')):
        return 'possible private security assessment'
    if len(parts) >= 2 and normalized[-2] == 'keys' and name.startswith('private'):
        return 'private-key location'
    return None


def git_paths(*args: str) -> list[str]:
    result = subprocess.run(['git', *args, '-z'], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return [os.fsdecode(p) for p in result.stdout.split(b'\0') if p]


def main() -> int:
    try:
        # Index contents, not merely working-tree changes. Also catches older tracked files.
        staged = git_paths('diff', '--cached', '--name-only', '--diff-filter=ACMR')
        tracked = git_paths('ls-files')
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f'Git index could not be inspected: {exc}', file=sys.stderr)
        return 2
    flagged = [(kind, path, reason)
               for kind, paths in (('staged', staged), ('tracked', tracked))
               for path in paths if (reason := sensitive_reason(path))]
    if flagged:
        print('STOP: Potential private/generated material in the Git index:', file=sys.stderr)
        for kind, path, reason in sorted(set(flagged)):
            print(f'  [{kind}] {path} — {reason}', file=sys.stderr)
        print('Keep local files; for a first commit use: git rm --cached -- PATH. For an existing commit use: git restore --staged -- PATH.', file=sys.stderr)
        return 1
    print(f'Git hygiene path check passed: {len(staged)} staged path(s), {len(tracked)} tracked path(s).')
    print('This checks filenames only. Review file contents for passwords, customer data and secrets.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
