![RemediTrace • field guide](docs/media/field-guide.svg)

[Home](README.md) · [Documentation](docs/README.md) · [Quick start](docs/START_HERE.md) · [FAQ](docs/FAQ.md)

# Contributing

**Good contributions are small, reproducible and respectful of evidence privacy.**

## Pick a contribution

| If you… | Start with… |
| :--- | :--- |
| Found a bug | Sanitized reproduction using fictional data. |
| Have an idea | Explain the use case before substantial implementation. |
| Want to improve docs | Clarify confusing steps without widening product claims. |
| Want to change code | Preserve evidence/verification semantics; add regression coverage. |

## Contribution workflow

```mermaid
flowchart LR
  A["Discuss scope"] --> B["Make a focused change"]
  B --> C["Add tests and docs"]
  C --> D["Review privacy and diff"]
  D --> E["Submit PR"]
```

1. Read the [quality gates](docs/QUALITY.md) and [known limitations](docs/KNOWN_LIMITATIONS.md).
2. Use fictional fixtures. Never commit credentials, private keys, real client evidence or host inventories.
3. Run applicable checks and report actual results, including failures.
4. Submit a focused PR, with a summary, test evidence and known limitations.

Submit only material you have the right to contribute under Apache-2.0. Discuss larger changes first. For vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of posting public details.

---

[Back to documentation](docs/README.md) · [Report a vulnerability safely](SECURITY.md)
