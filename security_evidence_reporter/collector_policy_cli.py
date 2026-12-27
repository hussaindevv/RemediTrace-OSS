"""Offline policy evaluation with explicit unsigned or enrolled-key verification."""

import argparse
import sys
from pathlib import Path

from security_evidence_reporter.collector_envelope import (
    read_envelope,
)
from security_evidence_reporter.policy_set_storage import (
    load_policy_set,
)
from security_evidence_reporter.policy_set_parser import (
    parse_gui_policy_set,
)
from security_evidence_reporter.live_policy_validation import (
    validate_live_rules,
)
from security_evidence_reporter.scanner_policy_preview import (
    evaluate_assessment_preview,
)


def load_signed_document(path, store, fingerprint):
    """Use an explicitly selected enrolled key, never a key from evidence."""
    from security_evidence_reporter.collector_signing import (
        MAX_SIGNED_BYTES, verify_evidence,
    )
    from security_evidence_reporter.collector_trust import load_trusted_key
    from security_evidence_reporter.collector_envelope import decode_envelope
    from security_evidence_reporter.integrity import read_regular_bytes

    key = load_trusted_key(store, fingerprint)
    data = read_regular_bytes(path, MAX_SIGNED_BYTES)
    payload = verify_evidence(data, key)
    return decode_envelope(payload)


def evaluate_document_policy(document, policy_path):
    """Evaluate a single already-loaded evidence snapshot; does not authenticate it."""
    text = load_policy_set(
        policy_path,
        parse_gui_policy_set,
    )

    rules = parse_gui_policy_set(text)
    validate_live_rules(rules)

    preview = evaluate_assessment_preview(
        document["assessment"],
        rules,
    )

    evaluations = tuple(preview.evaluations)

    if len(evaluations) != len(rules):
        raise ValueError("Evaluation count mismatch")

    indexed = {}

    for evaluation in evaluations:
        if evaluation.policy_id in indexed:
            raise ValueError("Duplicate policy result")
        indexed[evaluation.policy_id] = evaluation

    if set(indexed) != {rule.policy_id for rule in rules}:
        raise ValueError("Policy result identity mismatch")

    outcomes = []

    for rule in rules:
        evaluation = indexed[rule.policy_id]
        if (
            rule.policy_id != evaluation.policy_id
            or rule.version != evaluation.version
        ):
            raise ValueError("Policy identity mismatch")

        status = evaluation.status.value

        if status not in (
            "pass", "fail", "not_evaluated"
        ):
            raise ValueError("Unsupported evaluation result")

        outcomes.append((
            rule.check_id,
            rule.expected_value,
            status.upper(),
        ))

    return tuple(outcomes)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate previously collected evidence against "
            "a saved policy set without running a new scan."
        )
    )

    parser.add_argument(
        "--evidence",
        required=True,
        type=Path,
        help="Local collector evidence bundle",
    )

    parser.add_argument(
        "--policy",
        required=True,
        type=Path,
        help="Local RemediTrace policy set",
    )

    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Explicitly accept unauthenticated evidence for preview",
    )

    parser.add_argument(
        "--trust-store", type=Path,
        help="Local directory of independently enrolled public keys",
    )
    parser.add_argument(
        "--fingerprint",
        help="Expected enrolled signer SHA-256 public-key fingerprint",
    )

    args = parser.parse_args(argv)
    signed_requested = args.trust_store is not None or args.fingerprint is not None

    if signed_requested and (
        args.allow_unsigned or args.trust_store is None or args.fingerprint is None
    ):
        print(
            "EVALUATION REFUSED: Signed mode requires both --trust-store "
            "and --fingerprint, without --allow-unsigned.",
            file=sys.stderr,
        )
        return 2

    if not signed_requested and not args.allow_unsigned:
        print(
            "EVALUATION REFUSED: Evidence authenticity "
            "has not been verified. Use --allow-unsigned "
            "only for an explicitly unauthenticated preview.",
            file=sys.stderr,
        )
        return 2

    try:
        if signed_requested:
            document = load_signed_document(
                args.evidence, args.trust_store, args.fingerprint
            )
        else:
            document = read_envelope(args.evidence)

        outcomes = evaluate_document_policy(document, args.policy)

    except ImportError:
        print(
            "EVALUATION REFUSED: A required dependency is unavailable. "
            "Install the collector signing requirements for signed mode.",
            file=sys.stderr,
        )
        return 2
    except (
        OSError, ValueError, TypeError, KeyError,
        AttributeError, RecursionError, OverflowError,
    ):
        print(
            "EVALUATION REFUSED: Invalid evidence, "
            "untrusted signer, invalid signature, unsupported policy or inconsistent results.",
            file=sys.stderr,
        )
        return 2

    print("RemediTrace - Offline Evidence Policy Preview")
    print("--------------------------------------------")
    if signed_requested:
        print("Authentication: SIGNATURE VERIFIED AGAINST ENROLLED KEY")
        print("Evidence source: SIGNED COLLECTOR BUNDLE")
        print("Signer fingerprint:", args.fingerprint)
    else:
        print("Authentication: NOT VERIFIED")
        print("Evidence source: UNSIGNED COLLECTOR BUNDLE")
    print("No live scan performed.")
    print()

    for check_id, expected, status in outcomes:
        if type(expected) is bool:
            expected = "true" if expected else "false"

        print(
            f"{check_id}: {status} "
            f"(expected: {expected})"
        )

    statuses = [row[2] for row in outcomes]

    print()
    print("Matched:", statuses.count("PASS"))
    print("Mismatched:", statuses.count("FAIL"))
    print("Not evaluated:", statuses.count("NOT_EVALUATED"))
    print()
    print("Outcomes apply to the supplied historical evidence.")
    if signed_requested:
        print("Signature authenticates the supplied bytes relative to the enrolled key.")
        print("Physical host identity, evidence accuracy and freshness are not established.")
    else:
        print("Evidence origin and accuracy are not authenticated.")
    print("No security certification or remediation.")
    print("No assessment report saved.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
