![RemediTrace • field guide](../docs/media/field-guide.svg)

[Home](../README.md) · [Documentation](../docs/README.md) · [Quick start](../docs/START_HERE.md) · [FAQ](../docs/FAQ.md)

# Third-party licensing & provenance

**Know which terms apply before redistributing the project.**

## Three distinct categories

| Material | License / treatment |
| :--- | :--- |
| Original project code | [Apache 2.0](../LICENSE), subject to underlying rights. |
| Third-party dependencies | Their upstream licenses; installed separately, not vendored as wheels/native libraries. |
| Branding | No trademark grant; rights and provenance review remains limited. |

Pinned requirements include PySide6-Essentials and shiboken6 6.12.0 (intended LGPLv3 route where applicable), ReportLab, cryptography, Pillow, cffi, charset-normalizer and pycparser.

Read the [runtime pins](../release_tools/requirements-linux.txt), [collected license materials](../release_tools/THIRD-PARTY-NOTICES.txt) and [historical dependency inventory](dependency-inventory.json). The inventory distinguishes earlier observed versions from later runtime pins.

## Qt licensing

Users retain applicable LGPL modification, replacement and reverse-engineering rights for debugging modifications.

<details>
<summary>Upstream licensing and source references</summary>

- [Qt for Python licenses](https://doc.qt.io/qtforpython-6/licenses.html)
- [Qt LGPL obligations](https://www.qt.io/development/open-source-lgpl-obligations)
- [Qt licensing](https://doc.qt.io/qt-6/licensing.html)
- [Qt for Python source archives](https://download.qt.io/official_releases/QtForPython/pyside6/)

</details>

## Asset provenance

The owner reports sole human development, AI-assisted implementation/documentation and AI-generated branding. The original PNG retains its generation content credentials. Independent rights, trademark and complete source-provenance review remain outstanding.

> [!IMPORTANT]
> Do not distribute bundled libraries, wheels, native binaries or modified dependency packages until applicable copyright notices, corresponding source, replacement rights and component-specific obligations are verified. The inventory is preliminary, not a complete SBOM or legal clearance.

The verbatim legal texts and machine-readable inventory are kept separate from this explanatory guide.

---

[Back to documentation](../docs/README.md) · [Report a vulnerability safely](../SECURITY.md)
