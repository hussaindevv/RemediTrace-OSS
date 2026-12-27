============================================================
 REMEDITRACE / PROOF EDITION
 Linux source distribution • v0.2-dev community preview
============================================================

 START HERE: install -> launch -> review -> export authorized evidence

IMPORTANT: This is a Python-based source release, NOT a standalone binary,
RPM, AppImage, Flatpak, or signed/authenticated package.

Tested development environment: Fedora KDE, Python 3.14.
Other distributions need separate testing. Internet is required once for pip.
The app is offline for local scans after dependencies are installed.

01 / INSTALL FOR A LINUX TESTER
------------------------------------------------------------
1. Extract this ZIP into a permanent folder, e.g. ~/Applications/RemediTrace-Linux-v0.2-dev.
2. Open a terminal inside the extracted folder.
3. Run: python3 install.py
4. Search your desktop application menu for "RemediTrace".
5. Do not move the extracted folder afterward; the desktop shortcut references it.

The installer only writes to its extracted folder (.venv/) and your personal
~/.local/share/applications/ directory (or $XDG_DATA_HOME/applications).
No sudo is required. It never changes system security settings.

02 / UNINSTALL DESKTOP SHORTCUT
------------------------------------------------------------
  python3 install.py --uninstall-launcher
This does not delete the extracted folder or JSON/PDF evidence.
New evidence is saved under $XDG_DATA_HOME/remeditrace/ (or
~/.local/share/remeditrace/). Older releases may have stored evidence in
the application folder; back up BOTH locations before removing any folder.

03 / WHAT IS INCLUDED
------------------------------------------------------------
- security_evidence_reporter/: Python scanner and GUI
- examples/: fictional demo JSON files
- install.py: create a virtual environment, install dependencies, add launcher
- assets/: application icon
- release-manifest.json: committed source revision and SHA-256 member inventory (unsigned)

04 / WHAT IS NOT INCLUDED
------------------------------------------------------------
- Any user's assessments, reports, fingerprints, proof packages or history
- Existing .venv/, caches, editor files, backups, or local tests

05 / LIMITATIONS
------------------------------------------------------------
- Linux only; broader compatibility and usability testing is pending.
- Requires Python and pip/venv support; dependencies download during setup.
- Read-only checks are not a comprehensive security assessment.
- SHA-256 self-consistency is not a digital signature or proof of authorship.
- Launcher requires the installed directory not to be moved.
- PDF and evidence publication requires a local filesystem supporting hard links.
  Stage files locally before copying to removable media. Existing outputs are never replaced.
- This is a development preview; clean installation and security validation remain required.

06 / SIGNED COLLECTOR EVIDENCE (development workflow)
------------------------------------------------------------
The installer includes the same cryptography dependency as the signing prototype.
On the collector, choose an owner-only identity directory outside source control.
Use .venv/bin/python -m security_evidence_reporter.collector_identity --help for creation,
public-key export and signed collection commands. Use a strong unique passphrase.
Never transfer collector.key or a passphrase. Transfer only the public key and
authorized evidence, and independently confirm the public-key fingerprint.
Use .venv/bin/python -m security_evidence_reporter.collector_trust --help to enroll the key
on the reviewer. Use Evidence verification to select the signed evidence,
local trust directory, confirmed fingerprint, and optionally a saved policy set.
Verification does not establish physical device identity, evidence accuracy or
freshness. Policy matches do not certify security. Key rotation, revocation,
unattended collection and fully offline installation are not yet implemented.

07 / THIRD-PARTY SOFTWARE
------------------------------------------------------------

This application uses Qt for Python (PySide6-Essentials
and shiboken6), ReportLab, cryptography and their dependencies.

The intended Qt licensing route is LGPLv3.
Third-party components remain under their applicable licenses.

Nothing in the application distribution restricts applicable
rights to modify or replace LGPL-covered libraries or to
reverse engineer for debugging such modifications.

License and source information:
https://www.qt.io/development/open-source-lgpl-obligations
https://doc.qt.io/qtforpython-6/licenses.html
https://doc.qt.io/qt-6/licensing.html
https://www.gnu.org/licenses/lgpl-3.0.html
https://www.gnu.org/licenses/gpl-3.0.html

Dependencies are obtained separately during installation.
See THIRD-PARTY-NOTICES.txt for collected licensing materials.

Complete applicable license texts, copyright notices
and source availability requirements must be verified
before external distribution.

08 / PROJECT LICENSE
------------------------------------------------------------
Original RemediTrace code is licensed under Apache-2.0; see LICENSE and NOTICE.
Third-party dependencies retain their own terms. This archive is unsigned.

Documentation hub: https://github.com/hussaindevv/RemediTrace-OSS/tree/main/docs
