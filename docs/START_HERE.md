![RemediTrace • field guide](../docs/media/field-guide.svg)

[Home](../README.md) · [Documentation](../docs/README.md) · [Quick start](../docs/START_HERE.md) · [FAQ](../docs/FAQ.md)

# Quick start

**From a fresh checkout to your first fictional comparison.**

## Before you begin

| Requirement | Why |
| :--- | :--- |
| Linux (Fedora KDE is the development focus) | The observations are Linux-specific. |
| Git and Python 3 with pip/venv support | Clone and isolate the application dependencies. |
| Native Qt runtime libraries | Launch the desktop interface. |
| Internet for initial dependency setup | Download pinned Python packages. |

> [!CAUTION]
> Use your normal user account. Do not run the app as root. Do not test on a system without authorization.

## 1 · Install the application

```sh
git clone https://github.com/hussaindevv/RemediTrace-OSS.git
cd RemediTrace-OSS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r release_tools/requirements-linux.txt
```

The virtual environment keeps the project's Python packages separate from the system installation. If installation fails, record your distribution, Python version and sanitized error.

## 2 · Open the desktop

```sh
python -m security_evidence_reporter.gui
```

Start with the included fictional evidence rather than collecting real host data for a public demo. The GUI includes history, compare, verification and guided proof workflows.

## 3 · Try a fictional comparison

```sh
python -m security_evidence_reporter compare examples/before.json examples/after.json
python -m security_evidence_reporter report examples/before.json --output /tmp/remeditrace-demo.pdf
```

| Fictional snapshot | Recorded firewall observation |
| :--- | :--- |
| Before | Service inactive (warning) |
| After | Service active (pass) |

This is one fictional observation, not evidence that a real device was remediated. Choose a new output path if the PDF already exists.

## 4 · Check evidence integrity

```sh
python -m security_evidence_reporter.integrity verify examples/before.json
python -m security_evidence_reporter.integrity verify examples/before.json --strict
```

The sample lacks a sidecar. Non-strict verification may identify it as unverified legacy evidence; strict verification is designed to reject missing sidecars. A hash is not a signature.

## 5 · Run an authorized local scan

```sh
python -m security_evidence_reporter scan
```

New evidence is stored locally. Some checks may return UNKNOWN if a required command or permission is unavailable. Review results before export. Do not upload real host evidence to a public issue.

<details>
<summary>Troubleshooting</summary>

| Symptom | First check |
| :--- | :--- |
| Python package installation fails | Confirm the active virtual environment and supported Python wheels. |
| GUI does not open | Check native Qt runtime dependencies and the desktop session. |
| Check returns unknown | Read the associated explanation; do not elevate the whole application. |
| PDF destination exists | Select a new path; outputs are not overwritten. |
| Cannot find old assessments | Read [storage and migration](STORAGE.md) before deleting anything. |

</details>

Next: [FAQ](FAQ.md) · [Compatibility](LINUX_COMPATIBILITY.md) · [Signed evidence](HANDOVER.md).

---

[Back to documentation](../docs/README.md) · [Report a vulnerability safely](../SECURITY.md)
