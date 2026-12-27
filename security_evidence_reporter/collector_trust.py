"""Explicit, offline enrollment of independently confirmed Ed25519 public keys.

A trusted key identifies an enrolled signer, not a verified physical machine.
No private keys, automatic trust, network operations or evidence scanning.
"""
import argparse
import hmac
import os
import re
import stat
import sys
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from security_evidence_reporter.collector_signing import key_fingerprint
from security_evidence_reporter.integrity import read_regular_bytes

FINGERPRINT = re.compile(r"[0-9a-f]{64}")
KEY_BYTES = 32


def _check_fingerprint(value):
    if not isinstance(value, str) or not FINGERPRINT.fullmatch(value):
        raise ValueError("Expected a lowercase 64-character SHA-256 fingerprint")
    return value


def _decode_key(raw, expected):
    _check_fingerprint(expected)
    if type(raw) is not bytes or len(raw) != KEY_BYTES:
        raise ValueError("Expected exactly 32 raw Ed25519 public-key bytes")
    key = Ed25519PublicKey.from_public_bytes(raw)
    if not hmac.compare_digest(key_fingerprint(key), expected):
        raise ValueError("Public key does not match independently confirmed fingerprint")
    return key


def _open_store(directory, *, create=False):
    directory = Path(directory)
    if create:
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Trust directory must be owned by the current user and mode 0700")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _name(expected):
    return _check_fingerprint(expected) + ".pub"


def enroll_public_key(directory, public_key_file, expected_fingerprint):
    """Enroll only a key matching a fingerprint confirmed through a separate channel.

    The caller chooses the local trust directory; its parent must already exist.
    Existing enrollments are never overwritten, even if they match.
    """
    expected = _check_fingerprint(expected_fingerprint)
    raw = read_regular_bytes(Path(public_key_file), KEY_BYTES)
    _decode_key(raw, expected)
    store = _open_store(directory, create=True)
    temporary = ".enroll-" + uuid4().hex
    created = False
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=store)
        created = True
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, _name(expected), src_dir_fd=store, dst_dir_fd=store,
                follow_symlinks=False)
    finally:
        try:
            if created:
                os.unlink(temporary, dir_fd=store)
        finally:
            os.close(store)
    return expected


def load_trusted_key(directory, expected_fingerprint):
    """Load an explicitly enrolled key and verify its stored fingerprint."""
    expected = _check_fingerprint(expected_fingerprint)
    store = _open_store(directory)
    try:
        fd = os.open(_name(expected), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=store)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_size != KEY_BYTES):
                raise ValueError("Unsafe enrolled public-key file")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(KEY_BYTES + 1)
        finally:
            os.close(fd)
    finally:
        os.close(store)
    return _decode_key(raw, expected)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline collector public-key enrollment")
    commands = parser.add_subparsers(dest="command", required=True)
    for action in ("enroll", "inspect"):
        command = commands.add_parser(action)
        command.add_argument("--store", required=True, type=Path,
                             help="Private local trust directory, outside the source repository")
        command.add_argument("--fingerprint", required=True,
                             help="SHA-256 of raw public key, independently confirmed")
        if action == "enroll":
            command.add_argument("--public-key", required=True, type=Path,
                                 help="Raw 32-byte Ed25519 public key (NOT a private key)")
    args = parser.parse_args(argv)
    try:
        if args.command == "enroll":
            enroll_public_key(args.store, args.public_key, args.fingerprint)
            print("PUBLIC KEY ENROLLED")
        else:
            load_trusted_key(args.store, args.fingerprint)
            print("ENROLLED PUBLIC KEY VALID")
    except (OSError, ValueError, TypeError):
        print("TRUST OPERATION REFUSED: Missing, unsafe, mismatched or existing key.", file=sys.stderr)
        return 2
    print("Fingerprint:", args.fingerprint)
    print("Trust is based on the operator's independent fingerprint confirmation.")
    print("Physical device identity and evidence accuracy are not established.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
