![RemediTrace • field guide](../docs/media/field-guide.svg)

[Home](../README.md) · [Documentation](../docs/README.md) · [Quick start](../docs/START_HERE.md) · [FAQ](../docs/FAQ.md)

# Quality gates

**A change is not verified until the appropriate checks have actually run.**

## Five review passes

| Gate | Ask |
| :--- | :--- |
| Correctness | Does it do what the contract says? |
| Security | Is it least-privilege, private and safe on bad input? |
| Compatibility | What OS, command visibility and runtime were tested? |
| Regression | Do existing evidence and desktop/CLI workflows still work? |
| Clarity | Can a user understand the results and limitations? |

## Run in an isolated environment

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

The staged-path guard is not a content secret scanner. Use fictional inputs, inspect the diff, stage explicit paths, never run the app as root or delete user evidence.

## CI and native acceptance

```mermaid
flowchart LR
  A["Exact revision"] --> B["Dependencies"]
  B --> C["Compile and path checks"]
  C --> D["Regression suite"]
  D --> E["Synthetic GUI smoke"]
  E --> F["Archive verification"]
```

CI uses standard hosted Ubuntu runners and read-only repository permissions. Jobs are skipped while private to avoid private runner quota use. Public visibility, main pushes, pull requests and manual dispatch can trigger validation if Actions is enabled.

Separately test native install, scan, reopen, compare, proof verification, signed review and PDF export on each target OS. Record revision, actual results, failures and limitations. CI does not authenticate a software release.

## Evidence status

The license/notice packaging code and regression test exist. An earlier checklist recorded a focused packaging pass, but reproducible execution evidence for that claim has not been established in this review. Treat it as unverified until rerun. The fresh full community regression and archive tests remain outstanding.

See [publication checklist](PUBLIC_RELEASE_CHECKLIST.md) and [Actions](https://github.com/hussaindevv/RemediTrace-OSS/actions).

---

[Back to documentation](../docs/README.md) · [Report a vulnerability safely](../SECURITY.md)
