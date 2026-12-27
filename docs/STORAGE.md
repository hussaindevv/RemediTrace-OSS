![RemediTrace • field guide](../docs/media/field-guide.svg)

[Home](../README.md) · [Documentation](../docs/README.md) · [Quick start](../docs/START_HERE.md) · [FAQ](../docs/FAQ.md)

# Storage & safe migration

**Know where your evidence lives. Never delete the original just to upgrade.**

## Where files live

```text
$XDG_DATA_HOME/remeditrace/
  assessments/    JSON evidence + SHA-256 sidecars
  reports/        GUI exports + default CLI reports

Default: ~/.local/share/remeditrace/
```

An unset or relative XDG_DATA_HOME uses the default. Application-owned directories use owner-only mode 0700; new assessment files and sidecars use 0600. Other home directories are not chmod'd.

History, Compare, Verify and Guided Proof can read both the current XDG assessments and legacy project assessments. Duplicate byte-identical migrated scans are presented once. Existing data stays in place. CLI `scan --output-dir` and `report --output` allow explicit destinations.

## Move forward without moving originals

```mermaid
flowchart TD
  A["Locate old assessments"] --> B["Dry-run migration"]
  B --> C["Review summary and back up"]
  C --> D["Apply optional copy"]
  D --> E["Check history and fingerprints"]
  E --> F["Keep original files"]
```

> [!IMPORTANT]
> Nothing automatically moves or deletes old assessments. Migration copies valid records; it never overwrites existing conflicting files.

### 1 · Inspect and preview

```sh
python -m security_evidence_reporter storage-status
python -m security_evidence_reporter migrate-storage
```

### 2 · Back up and copy only if appropriate

Review the dry-run summary and make a private backup before applying.

```sh
python -m security_evidence_reporter migrate-storage --apply
```

Use `--from-dir PATH` for a different explicit legacy assessment directory.

| Input | Expected behavior |
| :--- | :--- |
| Valid JSON and matching sidecar | Copy bytes and sidecar using exclusive creation. |
| Valid legacy JSON without sidecar | Copy as unverified legacy; no new fingerprint invented. |
| Invalid or modified source | Reject. |
| Conflicting destination | Do not overwrite. |
| Old PDF reports | Remain untouched; back up separately. |

Avoid concurrent scans/imports during migration. If interrupted, inspect for incomplete copied pairs before retrying. A copy is not chain-of-custody proof.

<details>
<summary>Developer verification commands</summary>

```sh
python -m unittest discover -s tests -q
python -m compileall -q security_evidence_reporter tests release_tools tools
git diff --check
python -m security_evidence_reporter storage-status
python -m security_evidence_reporter migrate-storage
```

Check GUI history, verification, comparison, new XDG scans and PDF export manually. Do not remove original assessments or reports.

</details>

## Remaining limitations

Interrupted JSON/sidecar publication and integrity-aware history deduplication remain open review areas. Signed collector trust is separate: see [developer guide](HANDOVER.md). Preserve private backups.

---

[Back to documentation](../docs/README.md) · [Report a vulnerability safely](../SECURITY.md)
