"""Local, versioned and strictly validated policy set files."""

import json
import os
import stat
import tempfile
from pathlib import Path

from security_evidence_reporter.live_policy_validation import (
    validate_live_rules,
)


SCHEMA_VERSION = 2
MAX_FILE_BYTES = 32768
FORMAT = "remeditrace.policy-set"


def _document(rules):
    rules = tuple(rules)
    validate_live_rules(rules)

    checks = [rule.check_id for rule in rules]
    if len(checks) != len(set(checks)):
        raise ValueError("Duplicate policy checks")

    return {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "rules": [
            {
                "policy_id": rule.policy_id,
                "version": rule.version,
                "check_id": rule.check_id,
                "fact_id": rule.fact_id,
                "scope": rule.scope,
                "expected_value": rule.expected_value,
            }
            for rule in rules
        ],
    }


def _canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=True,
        allow_nan=False,
    )


def _unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value

    return result


def decode_policy_set(data, parser, *, with_legacy=False):
    """Return editor text only after validating the entire file."""

    if not isinstance(data, bytes):
        raise TypeError("Expected policy file bytes")

    if not 0 < len(data) <= MAX_FILE_BYTES:
        raise ValueError("Policy file size is invalid")

    document = json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_unique_object,
    )

    if not isinstance(document, dict):
        raise ValueError("Invalid policy document")

    if set(document) != {"format", "schema_version", "rules"}:
        raise ValueError("Unexpected policy document fields")

    if document["format"] != FORMAT:
        raise ValueError("Unsupported policy format")

    if (
        type(document["schema_version"]) is not int
        or document["schema_version"] not in (1, SCHEMA_VERSION)
    ):
        raise ValueError("Unsupported policy schema version")

    records = document["rules"]

    if not isinstance(records, list) or not 1 <= len(records) <= 6:
        raise ValueError("Invalid policy count")

    lines = []

    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Invalid policy record")

        if set(record) != {
            "policy_id", "version", "check_id",
            "fact_id", "scope", "expected_value",
        }:
            raise ValueError("Unexpected policy record fields")

        check = record["check_id"]
        value = record["expected_value"]

        if (
            not isinstance(check, str)
            or not check
            or any(c in check for c in "\r\n=")
        ):
            raise ValueError("Invalid check identity")

        if type(value) is bool:
            raw = "true" if value else "false"
        elif type(value) in (int, str):
            raw = str(value)
        else:
            raise ValueError("Unsupported expectation type")

        if (
            not raw
            or len(raw) > 180
            or any(c in raw for c in "\r\n=")
        ):
            raise ValueError("Invalid expectation")

        lines.append(f"{check}={raw}")

    text = "\n".join(lines)

    rules = parser(text)
    rebuilt = _document(rules)

    legacy = document["schema_version"] == 1
    if legacy:
        # Validate exactly the old positional format before normalization.
        # Original files are never rewritten; new evaluations use stable IDs.
        rebuilt["schema_version"] = 1
        for number, record in enumerate(rebuilt["rules"], 1):
            record["policy_id"] = f"remeditrace_gui_set_{number}"

    # Compare all fields and their JSON types. Never silently
    # discard a policy version, identity, scope or fact identity.
    if _canonical(rebuilt) != _canonical(document):
        raise ValueError("Unsupported or inconsistent policy metadata")

    return (text, legacy) if with_legacy else text


def encode_policy_set(rules, parser):
    """Encode policies that can be restored without semantic changes."""

    document = _document(rules)

    data = (
        json.dumps(
            document,
            indent=2,
            ensure_ascii=True,
            allow_nan=False,
        ) + "\n"
    ).encode("utf-8")

    decode_policy_set(data, parser)

    return data


def save_policy_set(path, rules, parser):
    """Publish a private local file without overwriting anything."""

    path = Path(path)
    data = encode_policy_set(rules, parser)

    if path.exists() or path.is_symlink():
        raise FileExistsError("Policy file already exists")

    fd, temporary = tempfile.mkstemp(
        prefix=".remeditrace-policy-",
        dir=path.parent,
    )

    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

        # Atomic publication; fails if destination already exists.
        os.link(temporary, path)

    finally:
        os.unlink(temporary)


def load_policy_set(path, parser, *, with_legacy=False):
    """Read a bounded regular file without following symlinks."""

    fd = os.open(
        Path(path),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )

    try:
        info = os.fstat(fd)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Policy file must be a regular file")

        if not 0 < info.st_size <= MAX_FILE_BYTES:
            raise ValueError("Invalid policy file size")

        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(MAX_FILE_BYTES + 1)

    finally:
        os.close(fd)

    return decode_policy_set(data, parser, with_legacy=with_legacy)
