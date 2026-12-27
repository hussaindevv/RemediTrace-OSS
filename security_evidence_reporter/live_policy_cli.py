"""Read-only live Linux policy preview from RemediTrace CLI."""

import argparse
import sys

from security_evidence_reporter.live_policy_validation import (
    LiveExpectationError,
    policy_expectation_help,
    validate_live_rules,
)

from security_evidence_reporter.fact_policy import PolicyRule
from security_evidence_reporter.policy_timeline_cli import (
    FACT_IDS,
    parse_expected,
)
from security_evidence_reporter.scanner_policy_preview import (
    capture_live_preview,
)


def build_parser():
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=policy_expectation_help(),
        description=(
            "Run a fresh read-only Linux scan and evaluate one "
            "user-defined policy expectation. This is not a "
            "security certification."
        )
    )

    parser.add_argument(
        "--check",
        required=True,
        choices=sorted(FACT_IDS),
        help="Registered Linux security check",
    )

    parser.add_argument(
        "--expect",
        required=True,
        help="Expected typed fact value",
    )

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    try:
        rule = PolicyRule(
            policy_id="remeditrace_live_preview",
            version="1.0.0",
            check_id=args.check,
            fact_id=FACT_IDS[args.check],
            scope="limited_legacy_scan",
            expected_value=parse_expected(
                args.check,
                args.expect,
            ),
        )

        validate_live_rules([rule])
        preview = capture_live_preview([rule])

        if len(preview.evaluations) != 1:
            raise ValueError("Unexpected evaluation count")

        evaluation = preview.evaluations[0]

        if (
            evaluation.policy_id != rule.policy_id
            or evaluation.version != rule.version
        ):
            raise ValueError("Evaluation identity mismatch")

        status = evaluation.status.value

        if status not in (
            "pass",
            "fail",
            "not_evaluated",
        ):
            raise ValueError("Unsupported policy result")

    except LiveExpectationError as error:
        print(
            "LIVE POLICY PREVIEW REFUSED: " + str(error),
            file=sys.stderr,
        )
        return 2

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
    ):
        print(
            "LIVE POLICY PREVIEW REFUSED",
            file=sys.stderr,
        )
        print(
            "Check the expected value, scan environment "
            "and available observations.",
            file=sys.stderr,
        )
        return 2

    print("RemediTrace - Live Linux Policy Preview")
    print("---------------------------------------")
    print("Check: " + args.check)
    print("Policy result: " + status.upper())

    if status == "pass":
        print(
            "Observed fact matched the user-defined expectation."
        )
    elif status == "fail":
        print(
            "Observed fact did not match the expectation."
        )
    else:
        print(
            "Insufficient applicable evidence to evaluate "
            "this expectation."
        )

    if args.check in ("linux.ssh.server_state", "linux.ssh.exposure_configuration"):
        print(
            "SSH policy scope: positive unit activation only. "
            "No observed activation is not proof of absence; "
            "a false expectation cannot PASS with these facts."
        )

    print("Evidence scope: LIMITED LEGACY SCAN")
    print("No automatic security certification.")
    print("No remediation performed.")
    print("No assessment report saved by this command.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
