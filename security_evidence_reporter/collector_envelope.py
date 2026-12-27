"""Versioned, explicitly unsigned collector evidence bundles."""

import json
import os
import stat
import tempfile
from pathlib import Path

from security_evidence_reporter.validation import (
    validate_assessment,
)


FORMAT = "remeditrace.collector-evidence"
SCHEMA_VERSION = 1
MAX_BYTES = 4 * 1024 * 1024


def _unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value

    return result


def _reject_constant(value):
    raise ValueError("Non-finite JSON value")


def validate_envelope(document):
    """Validate structure, never infer cryptographic authenticity."""

    if not isinstance(document, dict):
        raise ValueError("Invalid evidence envelope")

    if set(document) != {
        "format", "schema_version",
        "authentication", "assessment",
    }:
        raise ValueError("Unexpected envelope fields")

    if document["format"] != FORMAT:
        raise ValueError("Unsupported collector format")

    if (
        type(document["schema_version"]) is not int
        or document["schema_version"] != SCHEMA_VERSION
    ):
        raise ValueError("Unsupported collector version")

    if document["authentication"] != "unsigned":
        raise ValueError("Unsupported authentication claim")

    if not isinstance(document["assessment"], dict):
        raise ValueError("Invalid assessment payload")

    validate_assessment(document["assessment"])


def encode_envelope(assessment):
    """Create an unsigned evidence document from a validated scan."""

    document = {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "authentication": "unsigned",
        "assessment": assessment,
    }

    validate_envelope(document)

    data = (
        json.dumps(
            document,
            sort_keys=True,
            indent=2,
            ensure_ascii=True,
            allow_nan=False,
        ) + "\n"
    ).encode("utf-8")

    if not 0 < len(data) <= MAX_BYTES:
        raise ValueError("Evidence envelope too large")

    return data


def decode_envelope(data):
    """Decode and validate evidence without performing a scan."""

    if not isinstance(data, bytes):
        raise TypeError("Expected evidence bytes")

    if not 0 < len(data) <= MAX_BYTES:
        raise ValueError("Invalid evidence size")

    document = json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )

    validate_envelope(document)

    # Reject non-finite values, including overflowed JSON floats.
    json.dumps(document, allow_nan=False)

    return document


def write_envelope(path, assessment):
    """Publish a private evidence file without overwriting files."""

    path = Path(path)
    data = encode_envelope(assessment)

    if path.exists() or path.is_symlink():
        raise FileExistsError("Evidence file already exists")

    fd, temporary = tempfile.mkstemp(
        prefix=".remeditrace-collector-",
        dir=path.parent,
    )

    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

        os.link(temporary, path)

    finally:
        os.unlink(temporary)


def read_envelope(path):
    """Read bounded regular evidence files without following symlinks."""

    fd = os.open(
        Path(path),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )

    try:
        info = os.fstat(fd)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected a regular evidence file")

        if not 0 < info.st_size <= MAX_BYTES:
            raise ValueError("Invalid evidence file size")

        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(MAX_BYTES + 1)

    finally:
        os.close(fd)

    return decode_envelope(data)
