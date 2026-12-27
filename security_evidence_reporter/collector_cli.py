"""Standalone read-only Linux evidence collector."""

import argparse
import sys

from pathlib import Path

from security_evidence_reporter.collector_envelope import (
    read_envelope,
    write_envelope,
)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="RemediTrace independent evidence collector."
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
    )

    collect = commands.add_parser(
        "collect",
        help="Collect a new unsigned evidence bundle",
    )

    collect.add_argument(
        "--output",
        required=True,
        type=Path,
        help="New local evidence file; never overwritten",
    )

    inspect = commands.add_parser(
        "inspect",
        help="Validate an existing unsigned evidence bundle",
    )

    inspect.add_argument(
        "--file",
        required=True,
        type=Path,
    )

    args = parser.parse_args(argv)

    try:
        if args.command == "collect":
            if args.output.exists() or args.output.is_symlink():
                raise FileExistsError("Output already exists")

            # Inspection does not need to import the live scanner.
            from security_evidence_reporter.assessment import (
                create_assessment,
            )

            assessment = create_assessment()
            write_envelope(args.output, assessment)

            print("COLLECTOR: Evidence bundle created.")
            print("Recorded findings:", len(assessment["findings"]))
            print("Authentication: UNSIGNED")
            print("No remediation performed.")
            print("Evidence may contain sensitive machine information.")

        else:
            document = read_envelope(args.file)

            print("EVIDENCE STRUCTURE: VALID")
            print(
                "Recorded findings:",
                len(document["assessment"]["findings"]),
            )
            print("Authentication: NOT VERIFIED")
            print("No live scan performed.")
            print("Evidence structure validation is not certification.")

    except FileExistsError:
        print(
            "COLLECTOR REFUSED: Output already exists. "
            "Existing files were not overwritten.",
            file=sys.stderr,
        )
        return 2

    except (
        OSError, ValueError, TypeError, KeyError,
        RecursionError, OverflowError,
    ):
        print(
            "COLLECTOR REFUSED: Collection or evidence "
            "validation could not be completed.",
            file=sys.stderr,
        )
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
