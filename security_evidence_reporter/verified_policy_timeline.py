"""Compare verified historical facts under one versioned policy pack.

Matching SHA-256 sidecars demonstrate file consistency only.
Legacy host identity fields do not authenticate a device.
Policy-result changes are not proof of improved security.

No scanners run and no assessment files are modified.
"""

from dataclasses import dataclass
from pathlib import Path

from security_evidence_reporter.comparison import (
    compare_assessments,
)
from security_evidence_reporter.policy_pack import policy_pack_sha256
from security_evidence_reporter.fact_comparison import (
    compare_fact_snapshots,
)
from security_evidence_reporter.scanner_policy_preview import (
    evaluate_assessment_preview,
)
from security_evidence_reporter.verified_loader import (
    load_verified,
)


@dataclass(frozen=True)
class PolicyOutcomeDelta:
    policy_id: str
    version: str
    before_status: str
    after_status: str
    result_changed: bool


@dataclass(frozen=True)
class VerifiedPolicyTimeline:
    before_fingerprint: str
    after_fingerprint: str
    authenticity: str
    identity_check: str
    fact_changes: tuple
    policy_changes: tuple
    policy_definitions_sha256: str = ""


def _load_strict(path, label):
    loaded = load_verified(Path(path))

    if loaded.fingerprint_status != "match":
        raise ValueError(
            f"{label} assessment has no matching "
            "SHA-256 fingerprint. Comparison refused."
        )

    return loaded.assessment


def compare_saved_policy_timeline(
    before_path,
    after_path,
    rules,
):
    """Compare two verified assessments using identical policy rules.

    Comparison is limited to the subject and ordering checks
    enforced by the existing legacy comparison engine.
    """

    if not isinstance(rules, (list, tuple)):
        raise TypeError("Rules must be a list or tuple")
    rules = tuple(rules)
    definition_digest = policy_pack_sha256(rules)
    before = _load_strict(before_path, "Before")
    after = _load_strict(after_path, "After")

    # Reuse established same-host and chronology validation.
    # This is not cryptographic host authentication.
    compare_assessments(before, after)

    old_preview = evaluate_assessment_preview(before, rules)
    new_preview = evaluate_assessment_preview(after, rules)

    fact_changes = compare_fact_snapshots(
        old_preview.observations,
        new_preview.observations,
        same_subject_confirmed=True,
    )

    old_results = old_preview.evaluations
    new_results = new_preview.evaluations

    if len(old_results) != len(new_results):
        raise ValueError("Policy result sets do not match")

    policy_changes = []

    for old, new in zip(old_results, new_results):
        if (
            old.policy_id != new.policy_id
            or old.version != new.version
        ):
            raise ValueError("Policy identity changed")

        policy_changes.append(
            PolicyOutcomeDelta(
                policy_id=old.policy_id,
                version=old.version,
                before_status=old.status.value,
                after_status=new.status.value,
                result_changed=old.status != new.status,
            )
        )

    return VerifiedPolicyTimeline(
        before_fingerprint="match",
        after_fingerprint="match",
        authenticity="not_verified",
        identity_check="legacy_hostname_os_and_time",
        fact_changes=fact_changes,
        policy_changes=tuple(policy_changes),
        policy_definitions_sha256=definition_digest,
    )
