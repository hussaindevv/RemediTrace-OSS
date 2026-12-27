# Developer guide and signed evidence walkthrough

## Repository layout
- security_evidence_reporter/checks + check_registry + assessment: read-only observations.
- validation, integrity, verified_loader, storage, migration, history: local evidence.
- comparison, comparison_summary, report, comparison_report, proof_bundle: derived artifacts.
- observations, fact_policy, scanner_fact_bridge, policy_set_storage: policy/fact layer.
- collector_envelope, collector_signing, collector_identity, collector_trust,
  collector_policy_cli: signed evidence and explicit key trust.
- gui, observation_panel, signed_evidence_panel: desktop workflows.
- release_tools: source packaging and user-level desktop launcher.
- tests: regression suite; examples: synthetic fixture data.

## Signed evidence workflow (disposable local demo)
In an activated environment, choose a private directory outside any Git checkout.
Use a unique passphrase at interactive prompts; never pass it on the command line.
```sh
umask 077
DEMO=$(mktemp -d "$HOME/remeditrace-demo.XXXXXX")
python -m security_evidence_reporter.collector_identity init --identity "$DEMO/identity"
python -m security_evidence_reporter.collector_identity export-public --identity "$DEMO/identity" --output "$DEMO/public.raw"
```
Confirm the displayed fingerprint through an independent channel; substitute the
confirmed 64-character lowercase fingerprint below, not a value from untrusted evidence.
```sh
PIN=REPLACE_WITH_INDEPENDENTLY_CONFIRMED_FINGERPRINT
python -m security_evidence_reporter.collector_identity collect --identity "$DEMO/identity" --output "$DEMO/evidence.json" --fingerprint "$PIN"
python -m security_evidence_reporter.collector_trust enroll --store "$DEMO/trust" --public-key "$DEMO/public.raw" --fingerprint "$PIN"
```
In the GUI Evidence verification page, supply evidence.json, trust directory,
fingerprint, and optionally a saved policy. Inspect signature status and policy
results independently. Never share the identity directory. Even demo collection
from a real host may contain private data; use fictional fixtures for public demos.

## Maintenance
Use explicit Git paths. Keep evidence, keys, virtual environments and backups outside source control. Review licenses before redistribution. Record actual tests and limitations for every release. See [known limitations](KNOWN_LIMITATIONS.md) and [quality gates](QUALITY.md).
