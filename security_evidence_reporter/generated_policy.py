"""Stable identities for generated equality-rule definitions (not signatures)."""
import hashlib
import json
from security_evidence_reporter.fact_policy import PolicyRule


def generated_rule(check_id, fact_id, scope, expected_value):
    """Same typed definition => same ID; edited definition => a new ID."""
    fields = dict(version="1.0.0", check_id=check_id, fact_id=fact_id,
                  scope=scope, expected_value=expected_value)
    # Validate before hashing. The placeholder is never returned.
    PolicyRule(policy_id="local.generated", **fields)
    raw = json.dumps({"format": "remeditrace-generated-rule-v1", **fields},
                     sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                     allow_nan=False).encode("ascii")
    return PolicyRule(policy_id="remeditrace.rule." + hashlib.sha256(raw).hexdigest(), **fields)
