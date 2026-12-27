# Third-party licensing and provenance

This repository is an application-source distribution. Runtime dependencies are obtained separately from their upstream distribution channels; dependency wheels and native libraries are not vendored here.

The pinned requirements include PySide6-Essentials/shiboken6 6.12.0 (intended LGPLv3 route where applicable), ReportLab, cryptography, Pillow, cffi, charset-normalizer and pycparser. See the exact [runtime pins](../release_tools/requirements-linux.txt), [collected license materials](../release_tools/THIRD-PARTY-NOTICES.txt) and [historical dependency inventory](dependency-inventory.json). The inventory distinguishes older observed versions from the later release pins.

Users retain applicable LGPL library modification, replacement and reverse-engineering rights for debugging modifications. Consult the upstream terms:

- https://doc.qt.io/qtforpython-6/licenses.html
- https://www.qt.io/development/open-source-lgpl-obligations
- https://doc.qt.io/qt-6/licensing.html
- https://download.qt.io/official_releases/QtForPython/pyside6/

Original-code Apache-2.0 licensing does not relicense dependencies or grant trademark rights. The project owner reports sole human development, AI assistance and AI-generated branding. There has been no independent determination of rights or a complete source-provenance review. The original PNG retains its AI-generation content credentials.

Do not distribute bundled libraries, wheels, native binaries or modified dependency packages until the applicable copyright notices, corresponding-source, replacement and component-specific obligations have been verified. The available materials are preliminary and do not constitute a complete SBOM or legal clearance.
