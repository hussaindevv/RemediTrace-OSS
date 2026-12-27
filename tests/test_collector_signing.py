"""Cryptographic regression tests for collector evidence."""

import base64
import json
import unittest

from unittest.mock import patch

from security_evidence_reporter import collector_signing as signing
from security_evidence_reporter.collector_envelope import (
    encode_envelope,
)
from security_evidence_reporter.assessment import create_assessment
from security_evidence_reporter.models import Finding, Status


CHECKS = (
    "linux.firewalld.service",
    "linux.disk.luks_presence",
    "linux.ssh.server_state",
    "linux.selinux.enforcement",
    "linux.firewalld.runtime_zones",
    "linux.ssh.exposure_configuration",
)


def fixture():
    findings = [
        Finding(
            check_id=check,
            title="Synthetic signing test",
            status=Status.UNKNOWN,
            summary="Synthetic evidence unavailable.",
            recommendation="Review available evidence.",
            evidence={"error": "test_fixture"},
        )
        for check in CHECKS
    ]

    with patch(
        "security_evidence_reporter.assessment._run_registered_checks",
        return_value=findings,
    ):
        return encode_envelope(create_assessment())


class CollectorSigningTests(unittest.TestCase):

    def setUp(self):
        self.payload = fixture()
        self.private = signing.generate_signing_key()
        self.public = self.private.public_key()

        self.signed = signing.sign_evidence(
            self.payload, self.private
        )

    def modified(self, **fields):
        document = json.loads(self.signed)
        document.update(fields)
        return json.dumps(document).encode("utf-8")

    def test_valid_signature_preserves_exact_evidence(self):
        self.assertEqual(
            signing.verify_evidence(
                self.signed, self.public
            ),
            self.payload,
        )

    def test_original_whitespace_is_preserved(self):
        payload = self.payload + b"\n "

        signed = signing.sign_evidence(
            payload, self.private
        )

        self.assertEqual(
            signing.verify_evidence(signed, self.public),
            payload,
        )

    def test_wrong_public_key_rejected(self):
        wrong = signing.generate_signing_key().public_key()

        with self.assertRaises(ValueError):
            signing.verify_evidence(self.signed, wrong)

    def test_forged_key_identity_rejected(self):
        wrong = signing.generate_signing_key().public_key()

        forged = self.modified(
            key_id=signing.key_fingerprint(wrong)
        )

        with self.assertRaisesRegex(
            ValueError, "signature is invalid"
        ):
            signing.verify_evidence(forged, wrong)

    def test_modified_evidence_rejected(self):
        document = json.loads(self.payload)
        document["assessment"]["system"]["hostname"] = (
            "modified-test-host"
        )

        changed = json.dumps(document).encode()

        tampered = self.modified(
            payload=base64.b64encode(changed).decode()
        )

        with self.assertRaisesRegex(
            ValueError, "signature is invalid"
        ):
            signing.verify_evidence(tampered, self.public)

    def test_modified_signature_rejected_before_decode(self):
        document = json.loads(self.signed)

        signature = bytearray(
            base64.b64decode(document["signature"])
        )

        signature[0] ^= 1

        tampered = self.modified(
            signature=base64.b64encode(signature).decode()
        )

        with patch.object(signing, "decode_envelope") as decode:
            with self.assertRaises(ValueError):
                signing.verify_evidence(
                    tampered, self.public
                )

        decode.assert_not_called()

    def test_unknown_algorithm_rejected(self):
        with self.assertRaises(ValueError):
            signing.verify_evidence(
                self.modified(algorithm="none"),
                self.public,
            )

    def test_duplicate_fields_rejected(self):
        with self.assertRaises(ValueError):
            signing.verify_evidence(
                b'{"algorithm":"Ed25519","algorithm":"none"}',
                self.public,
            )

    def test_unsupported_schema_rejected(self):
        with self.assertRaises(ValueError):
            signing.verify_evidence(
                self.modified(schema_version=999),
                self.public,
            )

    def test_invalid_base64_rejected(self):
        with self.assertRaises(ValueError):
            signing.verify_evidence(
                self.modified(payload="!!!!"),
                self.public,
            )

    def test_unsigned_evidence_rejected(self):
        with self.assertRaises(ValueError):
            signing.verify_evidence(
                self.payload, self.public
            )

    def test_invalid_evidence_cannot_be_signed(self):
        with self.assertRaises(ValueError):
            signing.sign_evidence(
                b'{"invalid":true}', self.private
            )

    def test_oversized_signed_container_rejected(self):
        with self.assertRaises(ValueError):
            signing.verify_evidence(
                b" " * (signing.MAX_SIGNED_BYTES + 1),
                self.public,
            )


if __name__ == "__main__":
    unittest.main()
