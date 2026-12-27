![RemediTrace • field guide](../docs/media/field-guide.svg)

[Home](../README.md) · [Documentation](../docs/README.md) · [Quick start](../docs/START_HERE.md) · [FAQ](../docs/FAQ.md)

# Frequently asked questions

**Short answers to the questions that matter before you rely on evidence.**

## Basics

**What is RemediTrace?**  
A Linux desktop and CLI tool for collecting read-only observations, recording before/after evidence and producing local reports.

**Does it fix vulnerabilities?**  
No. It observes a narrow set of conditions; it does not automatically change firewall, SSH, encryption or SELinux settings.

**Does it need internet or an account?**  
Initial Python dependency installation normally needs internet. Local scan and review workflows do not require deliberate evidence uploads. No mandatory account service is planned.

## Reading results

| Term | Plain-language meaning |
| :--- | :--- |
| PASS | The specific observed condition passed; not an overall security verdict. |
| WARNING / other non-pass result | Read the individual finding and recommendation. |
| UNKNOWN | The tool could not establish the condition from available observations. |
| SHA-256 | A fingerprint of bytes, useful for comparison with a recorded hash. |
| Proof ZIP | A bundle whose internal consistency can be checked. |
| Signature | Verification relative to an independently confirmed enrolled public key. |

**Does a matching hash mean the machine was secure?**  
No. It does not establish origin, accuracy or remediation.

**What does a valid collector signature prove?**  
It authenticates supplied bytes relative to the enrolled key. It does not establish the physical device, accuracy, freshness or actual remediation.

## Installation and privacy

**Do I need sudo?**  
Do not run RemediTrace as root. Installing system dependencies separately may require normal administrator authorization. Some observations can remain unknown without privileges.

**Where is my evidence?**  
Under the absolute XDG data directory or the default `~/.local/share/remeditrace`. See [storage](STORAGE.md).

**Can I publish a report?**  
Only share authorized data after review. Reports may contain sensitive configuration; do not share private keys, real client records or host details publicly.

**Which distributions are supported?**  
See [Linux compatibility](LINUX_COMPATIBILITY.md). Fedora is the development focus; historical container results are not native compatibility certification.

**Can I install an RPM or DEB?**  
Not yet. The existing release builder creates an unsigned source ZIP; native packages and authenticated updates are future work.

**Can I use the code commercially?**  
Original project code is offered under Apache-2.0. Third-party terms and branding restrictions remain separate; see [licensing](THIRD_PARTY.md).

**Is this production-certified?**  
No. It is a development preview with [known limitations](KNOWN_LIMITATIONS.md).

---

[Back to documentation](../docs/README.md) · [Report a vulnerability safely](../SECURITY.md)
