# RemediTrace Portable Linux Compatibility Kit

This standalone probe checks command visibility only.

Requirements:
- Linux
- Python 3.10 or newer
- Permission from the device owner

It requires no PySide6, pip packages, or administrator privileges.

## Usage

Extract the ZIP and open a terminal inside the kit directory.

Run the probe:

    python3 portable_probe.py

Display JSON:

    python3 portable_probe.py --json

Optionally save a private JSON report:

    umask 077
    python3 portable_probe.py --json > compatibility-report.json

Review reports before sharing them.

## Information collected

- Distribution ID and family hint
- Six registered check identifiers
- Visibility of command names in PATH

The probe does not deliberately include usernames, hostnames,
IP addresses, machine IDs, or absolute executable paths.

Command visibility may still reveal configuration information.

## Limitations

- No security assessment is performed.
- No external commands are executed.
- No system security settings are modified.
- No network requests are made.
- No report is automatically saved or uploaded.
- JSON structure does not prove report authenticity.
- Command visibility does not establish Linux compatibility.

The included SHA-256 checksum detects accidental changes.
It does not authenticate the sender.

Actual Ubuntu, Debian, and Arch testing is still required.
