# Linux compatibility

Historical engineering results (2 December 2026, x86_64; not fresh community CI):

| Environment | Python | Regression | GUI smoke |
|---|---|---:|---|
| Fedora 44 native development | 3.14.10 | 1,027/1,027 | Passed |
| Ubuntu 24.04.5 LTS container | 3.12.3 | 1,027/1,027 | Passed |
| Debian 13.8 container | 3.13.5 | 1,027/1,027 | Passed |
| Arch Linux container | 3.14.10 | 1,027/1,027 | Passed |

On 8 December, the owner reported Fedora 45 KDE Plasma 6.8.4 (Wayland) and a separate Python 3.15.2 environment: dependency and compilation checks, 1,027 regressions and offscreen GUI smoke passed. The exact tested commit was not recorded; the owner reported interactive startup worked, but detailed per-workflow acceptance is unavailable.

Container tests share the host kernel and do not demonstrate native desktop or systemd behavior. Native installation and broad scanner accuracy outside Fedora are unverified. The community revision still requires fresh tests; GitHub-hosted Ubuntu CI is not a substitute for native Fedora acceptance.
