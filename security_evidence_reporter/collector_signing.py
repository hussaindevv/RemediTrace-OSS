"""Ed25519 authentication prototype for collector evidence."""

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from security_evidence_reporter.collector_envelope import (
    MAX_BYTES,
    decode_envelope,
)


FORMAT = "remeditrace.signed-collector-evidence"
SCHEMA_VERSION = 1
ALGORITHM = "Ed25519"
MAX_SIGNED_BYTES = 2 * MAX_BYTES

# Domain separation prevents signatures from being reused
# accidentally in unrelated application protocols.
DOMAIN = b"RemediTrace:collector-evidence:Ed25519:v1\x00"


def _unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate signed container field")
        result[key] = value

    return result


def _reject_constant(value):
    raise ValueError("Non-finite JSON value")


def _encode64(value):
    return base64.b64encode(value).decode("ascii")


def _decode64(value, maximum):
    if not isinstance(value, str):
        raise ValueError("Invalid encoded field")

    if not 0 < len(value) <= 4 * ((maximum + 2) // 3):
        raise ValueError("Invalid encoded field size")

    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise ValueError("Invalid base64 encoding") from None

    if not 0 < len(decoded) <= maximum:
        raise ValueError("Invalid decoded field size")

    if _encode64(decoded) != value:
        raise ValueError("Noncanonical base64 encoding")

    return decoded


def generate_signing_key():
    """Generate a new temporary Ed25519 private key."""
    return Ed25519PrivateKey.generate()


def key_fingerprint(public_key):
    """Identify a public key, without establishing trust in it."""

    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("Expected Ed25519 public key")

    return hashlib.sha256(
        public_key.public_bytes_raw()
    ).hexdigest()


def sign_evidence(payload, private_key):
    """Sign exact validated collector evidence bytes."""

    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")

    # Only structurally valid collector bundles may be signed.
    decode_envelope(payload)

    signature = private_key.sign(DOMAIN + payload)

    document = {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "algorithm": ALGORITHM,
        "key_id": key_fingerprint(private_key.public_key()),
        "payload": _encode64(payload),
        "signature": _encode64(signature),
    }

    data = (
        json.dumps(
            document,
            sort_keys=True,
            indent=2,
            ensure_ascii=True,
            allow_nan=False,
        ) + "\n"
    ).encode("utf-8")

    if not 0 < len(data) <= MAX_SIGNED_BYTES:
        raise ValueError("Signed evidence exceeds size limit")

    return data


def verify_evidence(data, public_key):
    """Return original evidence bytes after signature verification.

    The public key must be supplied independently by the caller.
    A matching fingerprint alone does not establish trust.
    """

    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("Expected Ed25519 public key")

    if not isinstance(data, bytes):
        raise TypeError("Expected signed evidence bytes")

    if not 0 < len(data) <= MAX_SIGNED_BYTES:
        raise ValueError("Invalid signed evidence size")

    try:
        document = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except RecursionError:
        raise ValueError("Invalid signed document nesting") from None

    if not isinstance(document, dict):
        raise ValueError("Invalid signed document")

    if set(document) != {
        "format", "schema_version",
        "algorithm", "key_id",
        "payload", "signature",
    }:
        raise ValueError("Unexpected signed document fields")

    if document["format"] != FORMAT:
        raise ValueError("Unsupported signed evidence format")

    if (
        type(document["schema_version"]) is not int
        or document["schema_version"] != SCHEMA_VERSION
    ):
        raise ValueError("Unsupported signed schema version")

    if document["algorithm"] != ALGORITHM:
        raise ValueError("Unsupported signature algorithm")

    if document["key_id"] != key_fingerprint(public_key):
        raise ValueError("Public key fingerprint mismatch")

    payload = _decode64(document["payload"], MAX_BYTES)
    signature = _decode64(document["signature"], 64)

    if len(signature) != 64:
        raise ValueError("Invalid Ed25519 signature length")

    try:
        public_key.verify(signature, DOMAIN + payload)
    except InvalidSignature:
        raise ValueError("Evidence signature is invalid") from None

    # Do not decode or interpret the inner evidence until
    # its signature has been successfully verified.
    decode_envelope(payload)

    return payload
