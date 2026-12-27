"""Registry-driven assessment execution regression tests."""

import unittest
from contextlib import ExitStack
from unittest.mock import patch

import security_evidence_reporter.assessment as engine

from security_evidence_reporter.check_registry import (
    CheckSpec,
    list_check_specs,
)
from security_evidence_reporter.models import Finding, Status


def fake_finding(check_id, status=Status.PASS):
    return Finding(
        check_id=check_id,
        title="Synthetic test finding",
        status=status,
        summary="Test observation only",
        evidence={"source": "unit-test"},
        recommendation="Test only",
    )


class RegistryExecutionTests(unittest.TestCase):

    def test_scanners_execute_in_registry_order(self):
        seen = []
        specs = list_check_specs()

        with ExitStack() as stack:
            stack.enter_context(
                patch.object(
                    engine.platform,
                    "system",
                    return_value="Linux",
                )
            )

            mocks = []

            for spec in specs:
                def scanner(os_name, check_id=spec.check_id):
                    seen.append((check_id, os_name))
                    return fake_finding(check_id)

                mocked = stack.enter_context(
                    patch.object(
                        engine,
                        spec.function_name,
                        side_effect=scanner,
                    )
                )
                mocks.append(mocked)

            result = engine.create_assessment()

        expected_ids = [spec.check_id for spec in specs]

        self.assertEqual(
            [item["check_id"] for item in result["findings"]],
            expected_ids,
        )
        self.assertEqual(
            seen,
            [(check_id, "Linux") for check_id in expected_ids],
        )

        for mocked in mocks:
            mocked.assert_called_once_with("Linux")

        self.assertEqual(result["schema_version"], 1)
        self.assertIn("assessment_id", result)
        self.assertIn("created_at", result)
        self.assertIn("system", result)

    def test_non_linux_passes_os_to_scanners(self):
        specs = list_check_specs()

        with ExitStack() as stack:
            stack.enter_context(
                patch.object(
                    engine.platform,
                    "system",
                    return_value="Windows",
                )
            )

            mocks = []

            for spec in specs:
                mocked = stack.enter_context(
                    patch.object(
                        engine,
                        spec.function_name,
                        return_value=fake_finding(
                            spec.check_id,
                            Status.NOT_APPLICABLE,
                        ),
                    )
                )
                mocks.append(mocked)

            result = engine.create_assessment()

        for mocked in mocks:
            mocked.assert_called_once_with("Windows")

        self.assertEqual(
            [item["status"] for item in result["findings"]],
            ["not_applicable"] * len(specs),
        )

    def test_unregistered_check_cannot_execute(self):
        untrusted = CheckSpec(
            "untrusted.example",
            "Untrusted check",
            "os",
            "system",
        )

        with patch.object(
            engine,
            "list_check_specs",
            return_value=(untrusted,),
        ):
            with self.assertRaises(ValueError):
                engine.create_assessment()

    def test_scanner_failure_is_not_hidden(self):
        specs = list_check_specs()

        with patch.object(
            engine.platform,
            "system",
            return_value="Linux",
        ), patch.object(
            engine,
            specs[0].function_name,
            side_effect=RuntimeError("Synthetic scanner failure"),
        ) as first, patch.object(
            engine,
            specs[1].function_name,
        ) as second:

            with self.assertRaises(RuntimeError):
                engine.create_assessment()

            first.assert_called_once_with("Linux")
            second.assert_not_called()


if __name__ == "__main__":
    unittest.main()
