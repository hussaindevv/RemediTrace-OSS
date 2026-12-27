"""Evaluate desktop policy files on headless Linux systems."""

import argparse
import sys

from security_evidence_reporter.policy_set_storage import (
    load_policy_set,
)
from security_evidence_reporter.policy_set_parser import (
    parse_gui_policy_set,
)
from security_evidence_reporter.live_policy_set_cli import (
    run_rules,
)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate a saved RemediTrace policy set using "
            "one fresh read-only Linux scan."
        )
    )

    parser.add_argument(
        "--file",
        required=True,
        help="Path to a supported local policy set JSON file",
    )

    args = parser.parse_args(argv)

    try:
        text, legacy = load_policy_set(
            args.file, parse_gui_policy_set, with_legacy=True
        )
        rules = parse_gui_policy_set(text)

    except (
        OSError, ValueError, TypeError, KeyError,
        RecursionError, OverflowError,
    ):
        print(
            "POLICY FILE REFUSED: Missing, unsafe, invalid "
            "or unsupported policy file. No scan started.",
            file=sys.stderr,
        )
        return 2

    if legacy:
        print("Legacy policy IDs normalized to stable definition IDs; original file unchanged.", file=sys.stderr)
    return run_rules(rules)


if __name__ == "__main__":
    raise SystemExit(main())
