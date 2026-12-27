![RemediTrace • field guide](../docs/media/field-guide.svg)

[Home](../README.md) · [Documentation](../docs/README.md) · [Quick start](../docs/START_HERE.md) · [FAQ](../docs/FAQ.md)

# Linux compatibility

**Separate what has been tested from what still needs native validation.**

## Historical test matrix

2 December 2026 · x86_64 · pre-community development results.

| Environment | Python | Regression | Offscreen GUI |
| :--- | :--- | ---: | :--- |
| Fedora 44 native development | 3.14.10 | 1,027/1,027 | Passed |
| Ubuntu 24.04.5 LTS container | 3.12.3 | 1,027/1,027 | Passed |
| Debian 13.8 container | 3.13.5 | 1,027/1,027 | Passed |
| Arch Linux container | 3.14.10 | 1,027/1,027 | Passed |

> [!NOTE]
> These are historical results, not a new CI badge or native compatibility certification.

### Fedora 45 follow-up

On 8 December the owner reported Fedora 45 KDE Plasma 6.8.4 (Wayland), using a separate Python 3.15.2 environment. Dependency consistency, compilation, 1,027 regressions and offscreen GUI smoke passed in the reported run. Interactive startup also reportedly worked. The exact tested revision and detailed interactive workflow results were not recorded.

## How to interpret the evidence

| Test type | Meaning |
| :--- | :--- |
| Unit / regression | Known automated cases pass in that environment. |
| Offscreen GUI smoke | Selected UI code paths work without a physical display. |
| Container | Isolated userspace; shares host kernel. |
| Native acceptance | Real OS, commands, service behavior and interactive desktop — still needed broadly. |

## What remains

Native installation and scanner accuracy outside Fedora are unverified. Fresh community-revision tests remain pending. Hosted Ubuntu CI cannot substitute for a native Fedora acceptance run.

If trying a new distribution, use the [portable probe](../tools/compatibility/README.md) to check command visibility, then report sanitized reproducible issues. Do not infer compatibility from the probe alone.

---

[Back to documentation](../docs/README.md) · [Report a vulnerability safely](../SECURITY.md)
