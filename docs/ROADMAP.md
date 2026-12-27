![RemediTrace • field guide](../docs/media/field-guide.svg)

[Home](../README.md) · [Documentation](../docs/README.md) · [Quick start](../docs/START_HERE.md) · [FAQ](../docs/FAQ.md)

# Community roadmap

**Build trust first. Expand only when real user needs justify it.**

## Direction

An Apache-2.0 community development preview. No proprietary activation or mandatory account service is planned. Keep evidence local and preserve backward compatibility.

```mermaid
flowchart TD
  A["Validate community baseline"] --> B["Fix reproducible defects"]
  B --> C["Improve normal-user Fedora installation"]
  C --> D["Review security and accessibility"]
  D --> E["Broaden native compatibility and release integrity"]
  E --> F["Evaluate requested checks and exports"]
```

| Priority | Work | Evidence before claiming completion |
| :--- | :--- | :--- |
| 01 | Publish and validate clean baseline; get real install feedback | Fresh revision-specific results |
| 02 | Resolve reproducible scanner/evidence bugs | Targeted and regression tests |
| 03 | Fedora native packaging and upgrades | Normal-user clean install, remove, upgrade |
| 04 | Key lifecycle, accessibility, history and privacy | Focused review and usable workflows |
| 05 | Native Linux compatibility and signed releases | Platform acceptance and authenticated artifacts |
| 06 | Consider new checks and exports | Maintained scope and real user need |

> [!NOTE]
> This is a priority order, not a schedule or a promise of supported platforms. See the [release checklist](PUBLIC_RELEASE_CHECKLIST.md) and [known limitations](KNOWN_LIMITATIONS.md).

---

[Back to documentation](../docs/README.md) · [Report a vulnerability safely](../SECURITY.md)
