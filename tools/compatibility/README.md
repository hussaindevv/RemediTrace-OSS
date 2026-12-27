![RemediTrace • field guide](../../docs/media/field-guide.svg)

[Home](../../README.md) · [Documentation](../../docs/README.md) · [Quick start](../../docs/START_HERE.md) · [FAQ](../../docs/FAQ.md)

# Portable compatibility kit

**Check which commands are visible — without running a security assessment.**

## Requirements

Linux, Python 3.10 or newer and permission from the device owner. No Qt, pip packages or administrator privileges required.

## Run the probe

Extract the kit ZIP or navigate to this folder in a checkout.

```sh
python3 portable_probe.py
python3 portable_probe.py --json
```

To save a private JSON output:

```sh
umask 077
python3 portable_probe.py --json > compatibility-report.json
```

Review the report before sharing.

| Collected | Not deliberately collected |
| :--- | :--- |
| Distribution ID and family hint | Usernames or hostnames |
| Six registered check identifiers | IP addresses or machine IDs |
| Command-name visibility in PATH | Absolute executable paths |

Command visibility may still reveal configuration information.

> [!IMPORTANT]
> This is a visibility probe, not a security or compatibility certification. No external commands run, no system settings change, no network request is made and no report is automatically saved or uploaded.

JSON structure and the kit checksum do not authenticate the sender. Native Linux validation remains necessary. See [compatibility matrix](../../docs/LINUX_COMPATIBILITY.md).

---

[Back to documentation](../../docs/README.md) · [Report a vulnerability safely](../../SECURITY.md)
