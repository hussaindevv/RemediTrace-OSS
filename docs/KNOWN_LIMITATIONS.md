# Known limitations

RemediTrace v0.2-dev is a development preview. It is neither a comprehensive security scanner nor an independent compliance or remediation certification.

- Six narrow Linux checks; missing commands, insufficient permissions and unsupported configurations can produce unknown results. Do not interpret absence of evidence as evidence of absence.
- Broader scanner review remains open for firewalld, SSH, LUKS and typed observation interpretation. Per-command bounds exist; hard end-to-end resource guarantees are not established.
- Local hashes and proof ZIPs are consistency checks. Signed evidence does not prove physical identity, freshness, accuracy or remediation; key rotation, revocation and unattended collection remain future work.
- Local assessment and sidecar recovery, history scaling, report redaction and handling of imported rich text require continuing review. Review all output before sharing. Hard-link-based publication may not work on all removable filesystems.
- The GUI still needs accessibility, responsiveness and broader desktop testing. Fedora is the development focus. Container tests do not validate native desktop or scanner behavior across distributions.
- The source archive is unsigned. Native packages, authenticated software releases and update mechanisms are not yet delivered.
- No external pilot, certification, support SLA or complete legal review is claimed.

Report reproducible issues with synthetic inputs. Use the private reporting route for suspected vulnerabilities.
