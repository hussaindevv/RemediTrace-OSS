# Local storage and safe legacy migration

## Change summary

- GUI and CLI **new** scans now save to `$XDG_DATA_HOME/remeditrace/assessments/`
  or, when XDG_DATA_HOME is unset/relative, `~/.local/share/remeditrace/assessments/`.
- GUI exports and default CLI reports save to the sibling `reports/` directory.
- Application-owned directories use owner-only mode 0700; new assessment files
  and SHA-256 sidecars use 0600. Other directories in the user's home are not chmod'd.
- GUI History, Compare, Verify and Guided Proof **read** both the XDG folder and
  original `<project>/assessments/` folder. Duplicate byte-identical migrated
  scans are presented once. Older data remains in place.
- `scan --output-dir` and `report --output` continue to permit explicit paths.

## Safe migration workflow

Nothing automatically moves or deletes old assessments.

```bash
python -m security_evidence_reporter storage-status
python -m security_evidence_reporter migrate-storage
# Review dry-run summary and make a private backup before optional copy:
python -m security_evidence_reporter migrate-storage --apply
```

`--from-dir PATH` lets you choose a different explicit legacy assessment
folder, for example a separate extracted source-release directory.

Migration checks each JSON against its adjacent fingerprint and validates
schema. Valid files are copied byte-for-byte with their sidecars, using an
exclusive creation method that refuses destination collisions. Files
lacking fingerprints remain **unverified legacy** after copying; the tool
never invents fingerprints. Invalid/modified source files are rejected.
Pre-existing conflicting destination files are never overwritten. Originals
and old reports remain untouched. The tool does not migrate arbitrary
reports or other content, which can be backed up/copied separately.

A copy is not a trusted chain of custody and SHA-256 is not a signature.
Avoid concurrent scans/imports while migrating; on a crash, inspect for
incomplete copied pairs before retrying. Keep your original private backup.

## Fedora verification

```bash
python -m unittest discover -s tests -q
python -m compileall -q security_evidence_reporter tests release_tools tools
git diff --check
python -m security_evidence_reporter storage-status
python -m security_evidence_reporter migrate-storage
```

Check the GUI manually: before and after assessments remain visible, saved
history and verification agree, a new scan lands in XDG storage, and PDF
exports succeed. Do not remove the original `assessments/` or `reports/`.

## Current limitations

Interrupted JSON/sidecar publication and integrity-aware history deduplication remain open audit findings. Back up originals. Signed collector evidence uses a separate key and trust workflow documented in HANDOVER.md. Local storage is not a trusted chain of custody.
