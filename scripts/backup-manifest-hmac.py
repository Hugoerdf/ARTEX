#!/usr/bin/env python3
"""Sign and verify ARTEX backup manifests with a dedicated HMAC key.

The authentication key is deliberately separate from the backup set: it is
read from ARTEX_BACKUP_HMAC_KEY, ARTEX_BACKUP_HMAC_KEY_FILE, or the same
assignments in the install .env. It is never read from the backup artifacts
(in particular not from the archived keys/secret.key), because a key carried
inside the set cannot authenticate that set.

Manifest format 2 ends with exactly one ``hmac_sha256=<hex>`` line. The MAC
covers a domain-separation prefix plus every manifest byte before that line,
so changing any metadata or artifact hash invalidates the signature.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import os
import re
import stat
import sys

DOMAIN = b"artex-backup-manifest-v2\0"
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_KEY_FILE_BYTES = 4096
KEY_ENV = "ARTEX_BACKUP_HMAC_KEY"
KEY_FILE_ENV = "ARTEX_BACKUP_HMAC_KEY_FILE"
SIGNATURE_RE = re.compile(rb"hmac_sha256=([0-9a-f]{64})\n\Z")


class ManifestError(Exception):
    pass


def parse_key(value: str, source: str) -> bytes:
    value = value.strip()
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) == 32:
            return decoded
    except (binascii.Error, ValueError):
        pass
    try:
        decoded = bytes.fromhex(value)
        if len(decoded) == 32:
            return decoded
    except ValueError:
        pass
    raise ManifestError(
        f"{source} must be a 32-byte key encoded as hex or base64 "
        "(generate one with: openssl rand -hex 32)"
    )


def read_key_file(path: str) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ManifestError(f"cannot read backup HMAC key file {path}: {exc.strerror}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ManifestError(f"backup HMAC key file is not a regular file: {path}")
        if info.st_mode & 0o077:
            raise ManifestError(
                f"backup HMAC key file is group/world-accessible (mode {stat.S_IMODE(info.st_mode):04o}): {path}; chmod 600 it"
            )
        if info.st_size > MAX_KEY_FILE_BYTES:
            raise ManifestError(f"backup HMAC key file is unexpectedly large: {path}")
        data = os.read(fd, MAX_KEY_FILE_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError(f"backup HMAC key file is not UTF-8 text: {path}") from exc
    return parse_key(value, f"backup HMAC key file {path}")


def read_env_assignments(path: str) -> dict[str, str]:
    """Read only the two HMAC assignments from .env, without executing it."""
    values: dict[str, str] = {}
    if not path or not os.path.exists(path):
        return values
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        raise ManifestError(f"cannot read env file {path}: {exc.strerror}") from exc
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        name, sep, value = line.partition("=")
        if not sep or name.strip() not in (KEY_ENV, KEY_FILE_ENV):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        else:
            # Compose/shell-style inline comments need whitespace before #.
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        values[name.strip()] = value
    return values


def check_env_file_permissions(path: str) -> None:
    try:
        info = os.stat(path)
    except OSError:
        return
    if info.st_mode & 0o077:
        raise ManifestError(
            f"env file holding the backup HMAC key is group/world-accessible "
            f"(mode {stat.S_IMODE(info.st_mode):04o}): {path}; chmod 600 it"
        )


def load_key(env_file: str, explicit_key_file: str | None) -> bytes:
    if explicit_key_file:
        return read_key_file(explicit_key_file)

    env_key = os.environ.get(KEY_ENV, "").strip()
    env_key_file = os.environ.get(KEY_FILE_ENV, "").strip()
    if env_key and env_key_file:
        raise ManifestError(f"both {KEY_ENV} and {KEY_FILE_ENV} are set; configure only one")
    if env_key_file:
        return read_key_file(env_key_file)
    if env_key:
        return parse_key(env_key, KEY_ENV)

    assignments = read_env_assignments(env_file)
    file_key = assignments.get(KEY_ENV, "").strip()
    file_key_path = assignments.get(KEY_FILE_ENV, "").strip()
    if file_key and file_key_path:
        raise ManifestError(f"both {KEY_ENV} and {KEY_FILE_ENV} are set in {env_file}; configure only one")
    if file_key or file_key_path:
        check_env_file_permissions(env_file)
    if file_key_path:
        return read_key_file(file_key_path)
    if file_key:
        return parse_key(file_key, f"{KEY_ENV} in {env_file}")

    raise ManifestError(
        f"no backup HMAC key configured: set {KEY_ENV} (32 bytes, hex or base64; "
        f"openssl rand -hex 32) or {KEY_FILE_ENV} in the environment or {env_file}, "
        "and store the key separately from the backup set"
    )


def read_manifest(path: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_MANIFEST_BYTES + 1)
    except OSError as exc:
        raise ManifestError(f"cannot read manifest {path}: {exc.strerror}") from exc
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest is unexpectedly large")
    if not data:
        raise ManifestError("manifest is empty")
    if b"\r" in data:
        raise ManifestError("manifest contains CR characters; refusing a non-canonical manifest")
    if not data.endswith(b"\n"):
        raise ManifestError("manifest does not end with a newline; refusing a truncated manifest")
    return data


def manifest_fields(payload: bytes) -> list[str]:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError("manifest is not UTF-8 text") from exc
    return text.splitlines()


def require_single_field(lines: list[str], prefix: str, expected: str | None = None) -> str:
    values = [line[len(prefix) :] for line in lines if line.startswith(prefix)]
    if len(values) != 1:
        raise ManifestError(f"manifest must contain exactly one {prefix} line")
    if expected is not None and values[0] != expected:
        raise ManifestError(f"unsupported manifest {prefix}{values[0]}")
    return values[0]


def signature_for(payload: bytes, key: bytes) -> str:
    return hmac.new(key, DOMAIN + payload, hashlib.sha256).hexdigest()


def sign_manifest(path: str, key: bytes) -> None:
    data = read_manifest(path)
    lines = manifest_fields(data)
    if any(line.startswith("hmac_sha256=") for line in lines):
        raise ManifestError("manifest already carries an hmac_sha256 line; refusing to re-sign it")
    require_single_field(lines, "format=", "2")
    require_single_field(lines, "hmac_alg=", "hmac-sha256")
    signature = signature_for(data, key)
    flags = os.O_WRONLY | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
        try:
            os.write(fd, f"hmac_sha256={signature}\n".encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise ManifestError(f"cannot sign manifest {path}: {exc.strerror}") from exc


def verify_manifest(path: str, key: bytes | None, allow_unsigned_legacy: bool) -> None:
    data = read_manifest(path)
    lines = data.splitlines(keepends=True)
    match = SIGNATURE_RE.fullmatch(lines[-1]) if lines else None

    if match is None:
        text_lines = manifest_fields(data)
        has_hmac = any(
            line.startswith("hmac_alg=") or line.startswith("hmac_sha256=")
            for line in text_lines
        )
        formats = [line[len("format=") :] for line in text_lines if line.startswith("format=")]
        if allow_unsigned_legacy and formats == ["1"] and not has_hmac:
            print(
                "warning: accepting an unsigned legacy format=1 manifest because "
                "--allow-unsigned-legacy-manifest was given; its hashes detect "
                "corruption, not tampering",
                file=sys.stderr,
            )
            return
        raise ManifestError(
            "manifest has no valid final hmac_sha256 signature; refusing an "
            "unsigned or downgraded backup manifest"
        )

    payload = b"".join(lines[:-1])
    text_lines = manifest_fields(payload)
    if any(line.startswith("hmac_sha256=") for line in text_lines):
        raise ManifestError("manifest contains multiple hmac_sha256 lines")
    require_single_field(text_lines, "format=", "2")
    require_single_field(text_lines, "hmac_alg=", "hmac-sha256")
    if key is None:
        raise ManifestError("no backup HMAC key configured")
    expected = signature_for(payload, key)
    actual = match.group(1).decode("ascii")
    if not hmac.compare_digest(expected, actual):
        raise ManifestError(
            "manifest HMAC-SHA256 mismatch (tampered manifest/artifacts or wrong backup HMAC key)"
        )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check-key", "sign", "verify"))
    parser.add_argument("--manifest")
    parser.add_argument("--env-file", default=".env")
    parser.add_argument("--key-file")
    parser.add_argument("--allow-unsigned-legacy", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.command == "check-key":
            load_key(args.env_file, args.key_file)
            return 0
        if not args.manifest:
            parser.error("--manifest is required")
        if args.command == "sign":
            sign_manifest(args.manifest, load_key(args.env_file, args.key_file))
            return 0
        # Load the key lazily only for signed manifests: an explicitly
        # allowed legacy manifest must remain restorable after the key is
        # introduced, while format=2 without a key still fails closed in
        # verify_manifest/load_key below.
        data = read_manifest(args.manifest)
        signed = bool(data.splitlines() and SIGNATURE_RE.fullmatch(data.splitlines(keepends=True)[-1]))
        key = load_key(args.env_file, args.key_file) if signed else None
        verify_manifest(args.manifest, key, args.allow_unsigned_legacy)
        return 0
    except ManifestError as exc:
        print(f"backup manifest HMAC: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
