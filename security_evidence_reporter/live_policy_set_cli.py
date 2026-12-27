"""One-scan, multiple-rule live Linux policy CLI."""

import argparse
import sys

from security_evidence_reporter.live_policy_validation import (
    LiveExpectationError,
    policy_expectation_help,
    validate_live_rules,
)

from security_evidence_reporter.generated_policy import generated_rule
from security_evidence_reporter.policy_pack import policy_pack_sha256
from security_evidence_reporter.policy_timeline_cli import (
    FACT_IDS,
    parse_expected,
)
from security_evidence_reporter.scanner_policy_preview import (
    capture_live_preview,
)


def parse_rules(raw_rules):
    """Require 1-6 unique explicit expectations."""
    if not 1 <= len(raw_rules) <= 6:
        raise ValueError("Provide one to six rules")

    rules = []
    seen = set()

    for line in raw_rules:
        if (
            not isinstance(line, str)
            or len(line) > 180
            or line.count("=") != 1
        ):
            raise ValueError("Invalid rule format")

        check, raw = (s.strip() for s in line.split("=", 1))

        if (
            check not in FACT_IDS
            or check in seen
            or not raw
        ):
            raise ValueError("Invalid or duplicate check")

        seen.add(check)

        rules.append(generated_rule(
            check_id=check,
            fact_id=FACT_IDS[check],
            scope="limited_legacy_scan",
            expected_value=parse_expected(check, raw),
        ))

    return rules


def main(argv=None):
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=policy_expectation_help(),
        description=(
            "Run one read-only Linux scan against multiple "
            "user-defined policy expectations."
        )
    )
    parser.add_argument(
        "--rule",
        action="append",
        required=True,
        help="check_id=expected_value (repeat up to six times)",
    )

    args = parser.parse_args(argv)

    try:
        rules = parse_rules(args.rule)
    except (ValueError, TypeError, KeyError):
        print(
            "LIVE POLICY SET REFUSED: Invalid policy inputs.",
            file=sys.stderr,
        )
        return 2

    return run_rules(rules)


def run_rules(rules):
    """Evaluate validated policies without regenerating identities."""
    try:
        validate_live_rules(rules)
        rules = tuple(rules)
        definition_digest = policy_pack_sha256(rules)
        preview = capture_live_preview(rules)
        results = tuple(preview.evaluations)

        if len(results) != len(rules):
            raise ValueError("Result count mismatch")

        indexed = {}
        for result in results:
            if result.policy_id in indexed:
                raise ValueError("Duplicate result identity")
            indexed[result.policy_id] = result
        if set(indexed) != {rule.policy_id for rule in rules}:
            raise ValueError("Result identity mismatch")

        output = []
        for rule in rules:
            result = indexed[rule.policy_id]
            if (
                result.policy_id != rule.policy_id
                or result.version != rule.version
            ):
                raise ValueError("Result identity mismatch")

            status = result.status.value

            if status not in ("pass", "fail", "not_evaluated"):
                raise ValueError("Unexpected status")

            output.append((rule.check_id, status.upper()))

    except LiveExpectationError as error:
        print(
            "LIVE POLICY PREVIEW REFUSED: " + str(error),
            file=sys.stderr,
        )
        return 2

    except (
        OSError, ValueError, TypeError,
        KeyError, AttributeError, UnicodeError,
    ):
        print(
            "LIVE POLICY SET REFUSED: Invalid inputs or unavailable observations.",
            file=sys.stderr,
        )
        return 2

    print("RemediTrace - Live Policy Set Preview")
    print("-------------------------------------")

    print("Policy definitions SHA-256: " + definition_digest)
    for check, status in output:
        print(f"{check}: {status}")

    print("Limited legacy scan; user-defined expectations only.")
    print("No security certification or remediation.")
    print("No report saved.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
