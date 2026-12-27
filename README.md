# RemediTrace — Proof Edition

![RemediTrace icon](assets/remeditrace-icon-128.png)

**Evidence, not assumptions.**

Offline-first, read-only Linux security evidence and remediation verification workbench. A community development preview (v0.2-dev), licensed under Apache-2.0 for original project code. Not a certified production scanner or compliance platform.

## What it does

- Collects six narrow Linux observations: firewalld service and zones, LUKS presence, SSH service and selected configuration, and SELinux enforcement.
- Saves local JSON assessments and SHA-256 sidecars; compares before/after observations.
- Exports PDF assessment and comparison reports and local proof ZIPs.
- Provides typed observations, saved policies, live and historical evaluation, and an independent offline collector.
- Supports Ed25519 signed evidence, encrypted PKCS#8 collector identities and explicitly enrolled public keys.
- Offers a PySide6 desktop interface and CLI.

## Get started on Linux

Install Python 3, Git, pip/venv support and the native Qt runtime libraries appropriate for your distribution. Fedora KDE is the main development environment. Run as a normal user, not root.

```sh
git clone https://github.com/hussaindevv/RemediTrace-OSS.git
cd RemediTrace-OSS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r release_tools/requirements-linux.txt
python -m security_evidence_reporter.gui
```

Dependency installation normally needs internet; local scans and signed evidence review do not. Only assess systems you are authorized to assess.

### CLI and fictional examples

```sh
python -m security_evidence_reporter --help
python -m security_evidence_reporter scan
python -m security_evidence_reporter compare examples/before.json examples/after.json
python -m security_evidence_reporter report examples/before.json --output /tmp/remeditrace-demo.pdf
python -m security_evidence_reporter.integrity verify examples/before.json
python -m security_evidence_reporter.collector_identity --help
python -m security_evidence_reporter.collector_trust --help
python -m security_evidence_reporter.collector_policy_cli --help
```

Use a new PDF destination each time. Examples are fictional and lack sidecars; verification may report unverified legacy evidence. For strict integrity verification add `--strict`.

## Evidence and privacy

New local evidence is stored under the absolute `$XDG_DATA_HOME/remeditrace` or `~/.local/share/remeditrace`. Legacy migration is explicit and copy-only. No deliberate evidence upload is required for the local workflows. Review reports before sharing; never publish real client evidence, host inventories, keys or passphrases.

SHA-256 sidecars and proof ZIPs demonstrate local consistency, not authenticity. A valid signature authenticates supplied bytes relative to an independently enrolled key; it does not establish physical device identity, observation accuracy, freshness or remediation. Unknown observations are not proof that a control passes.

## Development and validation

```sh
export QT_QPA_PLATFORM=offscreen
python -m pip check
python -m compileall -q security_evidence_reporter tests release_tools tools
python -m unittest discover -s tests -v
python -m tools.dev.acquisition_smoke
python -m release_tools.build --output "$(mktemp -d)/release.zip"
```

Prior development validation recorded 1,027 passing tests on Fedora 44 and Ubuntu, Debian and Arch containers, with a subsequent owner-reported Fedora 45 / Python 3.15.2 result. Those results predate this community repository. The first public CI run is configured to execute on the visibility change if GitHub Actions is enabled. Focused packaging tests on the exact new builder blob passed in an isolated synthetic repository; a fresh full application regression result is still pending.

The ZIP builder creates an unsigned source archive from committed files, not an RPM, DEB, authenticated package or standalone binary. Do not distribute dependency bundles without reviewing applicable obligations.

## Documentation

- [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Linux compatibility](docs/LINUX_COMPATIBILITY.md)
- [Storage and migration](docs/STORAGE.md)
- [Developer and signed collector guide](docs/HANDOVER.md)
- [Quality gates](docs/QUALITY.md)
- [Community roadmap](docs/ROADMAP.md)
- [Third-party licensing](docs/THIRD_PARTY.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## License

Original project code is offered under [Apache License 2.0](LICENSE), subject to third-party terms. See [NOTICE](NOTICE) and [third-party materials](release_tools/THIRD-PARTY-NOTICES.txt). Third-party libraries are installed separately. Branding is not a grant of trademark rights.

Maintained by the RemediTrace project.
