# Quality gates

Review correctness, security and least privilege, Linux compatibility, regression/integration and user clarity before accepting changes.

Inside an isolated virtual environment:

```sh
export QT_QPA_PLATFORM=offscreen
python -m pip check
python -m compileall -q security_evidence_reporter tests release_tools tools
python -m unittest discover -s tests -v
python tools/dev/check_staged.py
python -m tools.dev.acquisition_smoke
python -m release_tools.build --output "$(mktemp -d)/release.zip"
git diff --check
```

The staged-path guard is not a content secret scanner. Use only fictional fixtures, inspect changes and avoid broad staging. Never run the app as root or delete user evidence. Native install, scan, reopen, compare, proof verification, signed review and PDF export require separate interactive acceptance per target OS. Record revision, actual tests, failures and limitations.

CI uses standard hosted Ubuntu runners and read-only repository permissions. Jobs are skipped while private to avoid consuming private runner quota. Public visibility, subsequent main pushes, pull requests and manual dispatch can trigger validation, subject to Actions settings. No release is authenticated solely by a successful CI run.
