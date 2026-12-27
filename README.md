<p align="center">
  <img src="docs/media/hero.svg" alt="RemediTrace — Proof Edition. Offline-first, read-only Linux security evidence. Community development preview." width="100%">
</p>

<p align="center">
  <a href="docs/START_HERE.md"><strong>Get started</strong></a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="docs/FAQ.md">FAQ</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="CONTRIBUTING.md">Contribute</a> ·
  <a href="LICENSE">Apache 2.0</a>
</p>

# RemediTrace — Proof Edition

**See what changed. Keep the evidence. Verify what you can.**

RemediTrace is an offline-first Linux security evidence workbench. It helps you collect a small set of read-only observations, compare before and after snapshots, and produce local reports for review.

> [!IMPORTANT]
> This is v0.2-dev, a community development preview — not a certified security scanner, automatic remediation tool, or comprehensive compliance platform.

## 01 · How it works

![Animated workflow: Scan → Save → Compare → Verify → Share](docs/media/evidence-flow.gif)

| Step | What happens |
| :--- | :--- |
| **01 / Scan** | Observe supported Linux security settings without changing them. |
| **02 / Save** | Keep JSON evidence and SHA-256 fingerprints locally. |
| **03 / Compare** | See differences between before and after snapshots. |
| **04 / Verify** | Inspect integrity, proof ZIP consistency or separately signed evidence. |
| **05 / Share** | Review and export authorized PDF reports or evidence packages. |

Sharing is manual. No deliberate evidence upload is required for local workflows.

## 02 · What is inside

| Capability | Scope |
| :--- | :--- |
| Linux observations | Six checks covering firewalld service and zones, LUKS presence, SSH service and selected configuration, SELinux enforcement. |
| Evidence and reporting | Local JSON history, SHA-256 sidecars, before/after comparisons, PDF and proof ZIPs. |
| Policy evaluation | Typed observations, saved policies, live and historical evaluation. |
| Signed collection | Offline collector, Ed25519 signatures, encrypted PKCS#8 identities, explicit public-key enrollment. |
| Interfaces | PySide6 desktop and Python CLI. |

## 03 · Start on Linux

Fedora KDE is the main development environment. Install Git, Python 3 with pip/venv support, and the native Qt runtime libraries appropriate for your distribution. Run as a normal user.

```sh
git clone https://github.com/hussaindevv/RemediTrace-OSS.git
cd RemediTrace-OSS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r release_tools/requirements-linux.txt
python -m security_evidence_reporter.gui
```

Dependency installation normally requires internet. Local scanning and signed evidence review do not. Only assess systems you are authorized to assess.

**New to the project?** Follow the [step-by-step starter guide](docs/START_HERE.md), including a fictional example.

<details>
<summary>Expand CLI examples</summary>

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

Use a new PDF output path each time. Example JSON is fictional and lacks sidecars; verification may report unverified legacy evidence. Add `--strict` for strict integrity verification.

</details>

## 04 · Understand the trust boundary

| Evidence mechanism | What it establishes | What it does not establish |
| :--- | :--- | :--- |
| SHA-256 sidecar | Local byte consistency against a recorded hash | Who created the evidence |
| Proof ZIP | Package consistency | Real-world remediation or authenticity |
| Collector signature | Supplied bytes verified relative to an independently enrolled key | Physical device identity, accuracy, freshness or remediation |

> [!CAUTION]
> Unknown observations are not a security pass. Review exports before sharing. Keep private keys, passphrases, host inventories and real client evidence out of GitHub.

New local data uses an absolute `$XDG_DATA_HOME/remeditrace` or `~/.local/share/remeditrace`. Legacy migration is explicit and copy-only. See [storage](docs/STORAGE.md).

## 05 · Find your guide

| I want to… | Read |
| :--- | :--- |
| Install and try a safe demo | [Start here](docs/START_HERE.md) |
| Understand evidence and common questions | [FAQ](docs/FAQ.md) |
| Check my Linux distribution | [Linux compatibility](docs/LINUX_COMPATIBILITY.md) |
| Locate or migrate evidence | [Storage and migration](docs/STORAGE.md) |
| Learn the architecture and signed collector | [Developer guide](docs/HANDOVER.md) |
| See current boundaries | [Known limitations](docs/KNOWN_LIMITATIONS.md) |
| Run tests or contribute | [Quality gates](docs/QUALITY.md) · [Contributing](CONTRIBUTING.md) |
| Follow development | [Roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md) |
| Understand distribution rights | [Third-party licensing](docs/THIRD_PARTY.md) |
| Check release evidence | [Publication checklist](docs/PUBLIC_RELEASE_CHECKLIST.md) |

## 06 · Validation status

Historical development results recorded 1,027 passing regressions on Fedora 44 and Ubuntu, Debian and Arch containers. A later owner-run Fedora 45 / Python 3.15.2 check was also reported. These results predate this repository; they are not a fresh community CI pass.

The community workflow is configured for public visibility, main pushes and pull requests, subject to Actions settings. Fresh community regression, GUI/CLI and archive validation remain pending. See [quality gates](docs/QUALITY.md) and [Actions](https://github.com/hussaindevv/RemediTrace-OSS/actions).

## 07 · License and participation

Original project code is offered under [Apache License 2.0](LICENSE), subject to third-party terms. See [NOTICE](NOTICE) and the [collected third-party license materials](release_tools/THIRD-PARTY-NOTICES.txt). Dependencies are obtained separately; branding is not a trademark grant. The source ZIP is unsigned, not a native package or standalone binary.

Want to help? Read [Contributing](CONTRIBUTING.md). For suspected vulnerabilities use the [security policy](SECURITY.md), not a public report with sensitive details.

---

<p align="center"><strong>RemediTrace</strong> · Local evidence. Clear limits. Open development.</p>
