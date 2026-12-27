"""Persistent local Ed25519 identities with encrypted PKCS#8 storage."""
import argparse
import getpass
import warnings
import hmac
import os
import stat
import sys
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import UnsupportedAlgorithm
from security_evidence_reporter.collector_signing import (
    generate_signing_key, key_fingerprint, sign_evidence,
)
from security_evidence_reporter.collector_envelope import encode_envelope

KEY_NAME = "collector.key"
MAX_KEY_BYTES = 4096
ENCRYPTED_HEADER = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n"


def _validate_passphrase(passphrase):
    if type(passphrase) is not bytes or not 12 <= len(passphrase) <= 1023:
        raise ValueError("Passphrase must be 12 to 1023 UTF-8 bytes")
    return passphrase


def _prompt_passphrase(confirm=False):
    """Never fall back to echoed input when a hidden prompt is unavailable."""
    if not sys.stdin.isatty():
        raise ValueError("An interactive terminal is required")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        first = getpass.getpass("Collector passphrase: ").encode("utf-8")
        _validate_passphrase(first)
        if confirm:
            second = getpass.getpass("Confirm collector passphrase: ").encode("utf-8")
            if not hmac.compare_digest(first, second):
                raise ValueError("Passphrases do not match")
    return first


def _outside_git(path):
    resolved = Path(path).resolve()
    for directory in (resolved, *resolved.parents):
        if os.path.lexists(directory / ".git"):
            raise ValueError("Choose a path outside Git working trees")


def _directory(path, *, create=False, private=False):
    path = Path(path)
    _outside_git(path)
    if create:
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if private and (info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("Key directory must be owner-only (0700)")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _publish(fd, name, data):
    temporary = ".remeditrace-" + uuid4().hex
    created = False
    try:
        handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW, 0o600, dir_fd=fd)
        created = True
        with os.fdopen(handle, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd,
                follow_symlinks=False)
    finally:
        if created:
            os.unlink(temporary, dir_fd=fd)
    os.fsync(fd)


def initialize_identity(directory, *, passphrase):
    _validate_passphrase(passphrase)
    fd = _directory(directory, create=True, private=True)
    try:
        private = generate_signing_key()
        encrypted = private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(passphrase),
        )
        _publish(fd, KEY_NAME, encrypted)
        return key_fingerprint(private.public_key())
    finally:
        os.close(fd)


def load_identity(directory, *, passphrase):
    _validate_passphrase(passphrase)
    fd = _directory(directory, private=True)
    try:
        handle = os.open(KEY_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=fd)
        try:
            info = os.fstat(handle)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1 or not 0 < info.st_size <= MAX_KEY_BYTES):
                raise ValueError("Unsafe private key file")
            with os.fdopen(handle, "rb", closefd=False) as stream:
                raw = stream.read(MAX_KEY_BYTES + 1)
        finally:
            os.close(handle)
    finally:
        os.close(fd)
    if len(raw) > MAX_KEY_BYTES or not raw.startswith(ENCRYPTED_HEADER):
        raise ValueError("Encrypted PKCS#8 identity required; legacy keys are not supported")
    try:
        private = serialization.load_pem_private_key(raw, password=passphrase)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ValueError("Cannot unlock encrypted identity") from exc
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 identity")
    return private


def identity_fingerprint(directory, *, passphrase):
    return key_fingerprint(load_identity(directory, passphrase=passphrase).public_key())


def export_public_key(directory, output, *, passphrase):
    public = load_identity(directory, passphrase=passphrase).public_key()
    path = Path(output)
    _outside_git(path)
    fd = _directory(path.parent)
    try:
        _publish(fd, path.name, public.public_bytes_raw())
    finally:
        os.close(fd)
    return key_fingerprint(public)


def collect_signed(directory, output, expected_fingerprint, *, passphrase):
    private = load_identity(directory, passphrase=passphrase)
    fingerprint = key_fingerprint(private.public_key())
    if (not isinstance(expected_fingerprint, str)
            or not expected_fingerprint.isascii()
            or not hmac.compare_digest(fingerprint, expected_fingerprint)):
        raise ValueError("Local signing identity fingerprint mismatch")
    path = Path(output)
    _outside_git(path)
    fd = _directory(path.parent)
    try:
        try:
            os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("Output already exists")
        from security_evidence_reporter.assessment import create_assessment
        assessment = create_assessment()
        signed = sign_evidence(encode_envelope(assessment), private)
        _publish(fd, path.name, signed)
    finally:
        os.close(fd)
    return fingerprint, len(assessment["findings"])


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local collector signing identity")
    commands = parser.add_subparsers(dest="command", required=True)
    for action in ("init", "fingerprint", "export-public", "collect"):
        command = commands.add_parser(action)
        command.add_argument("--identity", required=True, type=Path,
                             help="Owner-only directory outside Git; parent must exist")
        if action in ("export-public", "collect"):
            command.add_argument("--output", required=True, type=Path)
        if action == "collect":
            command.add_argument("--fingerprint", required=True,
                                 help="Expected local signing key fingerprint")
    args = parser.parse_args(argv)
    try:
        passphrase = _prompt_passphrase(confirm=args.command == "init")
        if args.command == "init":
            fingerprint = initialize_identity(args.identity, passphrase=passphrase)
            print("LOCAL SIGNING IDENTITY CREATED")
            print("Private key encrypted at rest. Never share or upload it.")
        elif args.command == "fingerprint":
            fingerprint = identity_fingerprint(args.identity, passphrase=passphrase)
        elif args.command == "export-public":
            fingerprint = export_public_key(args.identity, args.output, passphrase=passphrase)
            print("PUBLIC KEY EXPORTED")
        else:
            fingerprint, count = collect_signed(args.identity, args.output, args.fingerprint, passphrase=passphrase)
            print("SIGNED COLLECTOR EVIDENCE CREATED")
            print("Recorded findings:", count)
            print("Evidence may contain sensitive machine information.")
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError,
            EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print("OPERATION REFUSED: unsafe path, existing output, invalid key/passphrase or collection failure.",
              file=sys.stderr)
        return 2
    print("Signer fingerprint:", fingerprint)
    print("Reviewer trust must be established independently.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
