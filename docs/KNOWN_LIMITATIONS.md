![RemediTrace • field guide](../docs/media/field-guide.svg)

[Home](../README.md) · [Documentation](../docs/README.md) · [Quick start](../docs/START_HERE.md) · [FAQ](../docs/FAQ.md)

# Known limitations

**The boundaries are as important as the features.**

> [!IMPORTANT]
> RemediTrace v0.2-dev is a development preview. No comprehensive security assessment, independent remediation certification or compliance verdict is offered.

| Area | Current boundary |
| :--- | :--- |
| Scanner coverage | Six narrow Linux checks only. Missing tools and permissions can cause UNKNOWN. |
| Scanner correctness | Firewalld, SSH, LUKS and typed interpretation need continued review; hard resource guarantees are not established. |
| Evidence | Hashes and proof ZIPs establish consistency, not authenticity. Signatures do not establish physical identity, freshness, accuracy or remediation. |
| Key lifecycle | Rotation, revocation and unattended collection are future work. |
| Storage and privacy | Sidecar recovery, history scaling, redaction and imported rich text need review. Inspect all exports. |
| Filesystems | Hard-link publication may not work on removable filesystems; stage locally. |
| Desktop | Accessibility, responsiveness and broader desktop tests remain open. |
| Platform support | Fedora is the focus; container tests do not establish native support elsewhere. |
| Distribution | Unsigned source archive; no native packages or authenticated updates yet. |
| Assurance | No external pilot, production certification, support SLA or complete legal clearance. |

## Before relying on a result

```mermaid
flowchart TD
  A["Read the individual finding"] --> B{"Observation established?"}
  B -->|No| C["Treat as unknown and investigate"]
  B -->|Yes| D["Interpret only the recorded condition"]
  D --> E["Review evidence and scope"]
  C --> E
  E --> F["Make no blanket security claim"]
```

Report reproducible issues using synthetic inputs. For suspected vulnerabilities use the [security policy](../SECURITY.md).

---

[Back to documentation](../docs/README.md) · [Report a vulnerability safely](../SECURITY.md)
