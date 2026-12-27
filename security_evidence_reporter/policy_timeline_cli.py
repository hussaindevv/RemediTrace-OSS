"""Read-only CLI for fingerprint-checked historical policy comparison.

Policy results describe rule matches, not security certification.
SHA-256 sidecars do not authenticate evidence origin.
"""

import argparse
import sys

from security_evidence_reporter.fact_policy import PolicyRule
from security_evidence_reporter.scanner_fact_bridge import FACT_IDS
from security_evidence_reporter.verified_policy_timeline import (
    compare_saved_policy_timeline,
)


KINDS = {
    "linux.firewalld.service": "text",
    "linux.disk.luks_presence": "count",
    "linux.ssh.server_state": "boolean",
    "linux.selinux.enforcement": "text",
    "linux.firewalld.runtime_zones": "count",
    "linux.ssh.exposure_configuration": "boolean",
}


def parse_expected(check_id, raw):
    """Parse only the declared fact type, without coercion."""

    kind = KINDS[check_id]

    if kind == "boolean":
        if raw == "true":
            return True
        if raw == "false":
            return False
        raise ValueError("Boolean expectation must be true or false")

    if kind == "count":
        if (
            not raw
            or not raw.isascii()
            or not raw.isdecimal()
            or (len(raw) > 1 and raw.startswith("0"))
            or len(raw) > 6
        ):
            raise ValueError(
                "Count must be a nonnegative decimal integer"
            )

        number = int(raw)

        if number > 100000:
            raise ValueError("Count exceeds supported range")

        return number

    return raw


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Compare two saved assessments against one versioned "
            "policy. Both SHA-256 sidecars must match. "
            "No security certification is performed."
        ),
    )

    parser.add_argument("before", help="Earlier assessment JSON")
    parser.add_argument("after", help="Later assessment JSON")

    parser.add_argument(
        "--check",
        required=True,
        choices=sorted(FACT_IDS),
        help="Registered security check ID",
    )

    parser.add_argument(
        "--expect",
        required=True,
        help="Expected fact value for the selected check",
    )

    parser.add_argument(
        "--policy-id",
        default="local.user_expectation",
        help="Versioned local policy identifier",
    )

    parser.add_argument(
        "--policy-version",
        default="1.0.0",
        help="Policy version: major.minor.patch",
    )

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    try:
        rule = PolicyRule(
            policy_id=args.policy_id,
            version=args.policy_version,
            check_id=args.check,
            fact_id=FACT_IDS[args.check],
            scope="limited_legacy_scan",
            expected_value=parse_expected(
                args.check,
                args.expect,
            ),
        )

        result = compare_saved_policy_timeline(
            args.before,
            args.after,
            [rule],
        )

    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(
            "Policy comparison refused: "
            + type(exc).__name__,
            file=sys.stderr,
        )
        print(
            "Check input values, file integrity, host fields, "
            "and chronological order.",
            file=sys.stderr,
        )
        return 2

    print("RemediTrace — Verified Historical Policy Preview")
    print("------------------------------------------------")
    print("Before fingerprint: " + result.before_fingerprint)
    print("After fingerprint: " + result.after_fingerprint)
    print("Policy definitions SHA-256: " + result.policy_definitions_sha256)
    print("Evidence origin: NOT AUTHENTICATED")
    print("Host identity: NOT CRYPTOGRAPHICALLY VERIFIED")

    for change in result.policy_changes:
        print("Policy: " + change.policy_id)
        print("Policy version: " + change.version)
        print("Before rule result: " + change.before_status)
        print("After rule result: " + change.after_status)
        print(
            "Rule outcome changed: "
            + ("yes" if change.result_changed else "no")
        )

    changed = sum(
        item.change_type != "unchanged"
        for item in result.fact_changes
    )

    print("Typed facts compared: " + str(len(result.fact_changes)))
    print("Changed fact records: " + str(changed))
    print("No automatic security-improvement conclusion.")
    print("Assessment files not modified.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
