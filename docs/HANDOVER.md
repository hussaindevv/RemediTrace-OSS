![RemediTrace • field guide](../docs/media/field-guide.svg)

[Home](../README.md) · [Documentation](../docs/README.md) · [Quick start](../docs/START_HERE.md) · [FAQ](../docs/FAQ.md)

# Developer guide & signed evidence

**Understand the architecture, then follow the trust workflow one step at a time.**

## Architecture at a glance

```mermaid
flowchart TD
  A["Linux observations"] --> B["Assessment and validation"]
  B --> C["Local evidence and fingerprints"]
  C --> D["Compare and report"]
  C --> E["Policy evaluation"]
  F["Independent collector"] --> G["Signed evidence"]
  G --> H["Enrolled public key review"]
  H --> E
  D --> I["Local proof ZIP and PDF"]
```

| Area | Main modules |
| :--- | :--- |
| Scanner | `checks/`, `check_registry`, `assessment` |
| Evidence | `validation`, `integrity`, `verified_loader`, `storage`, `migration`, `history` |
| Output | `comparison`, `comparison_summary`, `report`, `comparison_report`, `proof_bundle` |
| Policy | `observations`, `fact_policy`, `scanner_fact_bridge`, `policy_set_storage` |
| Signing and trust | `collector_envelope`, `collector_signing`, `collector_identity`, `collector_trust`, `collector_policy_cli` |
| Desktop | `gui`, `observation_panel`, `signed_evidence_panel` |
| Distribution and tests | `release_tools/`, `tests/`, `examples/` |

Python modules are under `security_evidence_reporter/` unless a top-level path is specified.

## Signed evidence in four steps

```mermaid
flowchart LR
  A["Create collector identity"] --> B["Export public key"]
  B --> C["Confirm fingerprint independently"]
  C --> D["Enroll public key"]
  A --> E["Collect signed evidence"]
  E --> F["Review signature"]
  D --> F
```

> [!CAUTION]
> Keep the private identity directory and passphrase private. Only public keys and authorized evidence may be transferred. Even demo collection on a real host can reveal private data.

### 1 · Create a disposable local identity

Activate the project environment first. Use an owner-only directory outside the Git checkout. Enter a strong unique passphrase interactively; do not pass it on the command line.

```sh
umask 077
DEMO=$(mktemp -d "$HOME/remeditrace-demo.XXXXXX")
python -m security_evidence_reporter.collector_identity init --identity "$DEMO/identity"
python -m security_evidence_reporter.collector_identity export-public --identity "$DEMO/identity" --output "$DEMO/public.raw"
```

### 2 · Confirm the key

Confirm the displayed fingerprint using an independent trusted channel. Replace the placeholder below with the confirmed 64-character lowercase fingerprint, not a value obtained from untrusted evidence.

```sh
PIN=REPLACE_WITH_INDEPENDENTLY_CONFIRMED_FINGERPRINT
```

### 3 · Collect and enroll

```sh
python -m security_evidence_reporter.collector_identity collect --identity "$DEMO/identity" --output "$DEMO/evidence.json" --fingerprint "$PIN"
python -m security_evidence_reporter.collector_trust enroll --store "$DEMO/trust" --public-key "$DEMO/public.raw" --fingerprint "$PIN"
```

### 4 · Review

Open the GUI's Evidence verification page. Supply the signed evidence file, trust directory, confirmed fingerprint and optionally a saved policy. Inspect signature and policy outcomes independently. A signature is not proof of physical identity, accuracy, freshness or remediation.

## Maintenance

Use explicit Git paths and fictional test fixtures. Keep keys, evidence, virtual environments and backups outside source control. Record actual test results and limitations; review licensing before redistributing. See [quality gates](QUALITY.md) and [known limitations](KNOWN_LIMITATIONS.md).

---

[Back to documentation](../docs/README.md) · [Report a vulnerability safely](../SECURITY.md)
