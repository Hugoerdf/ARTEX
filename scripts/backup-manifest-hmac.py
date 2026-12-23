#!/usr/bin/env python3
"""Sign/verify ARTEX backup manifests and encrypt/decrypt backup artifacts.

Two dedicated keys, deliberately separate from the backup set and from each
other:

- the manifest HMAC key (ARTEX_BACKUP_HMAC_KEY[_FILE]) authenticates the
  manifest;
- the artifact encryption key (ARTEX_BACKUP_ENCRYPTION_KEY[_FILE]) encrypts
  every artifact at rest, so a stolen backup set does not carry keys/ or
  the database dump in clear.

Either key may instead come from the same assignments in the install .env.
Neither is ever read from the backup artifacts (in particular not from the
archived keys/secret.key), because a key carried inside the set cannot
protect that set. Using the same value for both keys is refused.

Manifest format 3 (current) lists encrypted artifacts (``*.enc``) and ends
with exactly one ``hmac_sha256=<hex>`` line. The MAC covers a
domain-separation prefix plus every manifest byte before that line, so
changing any metadata or artifact hash invalidates the signature. Format 2
(signed, plaintext artifacts) and format 1 (unsigned, plaintext) are legacy:
restore.sh refuses them without explicit legacy flags.

Artifact encryption is encrypt-then-MAC: AES-256-CTR via the ``openssl``
CLI (already assumed by the install docs for key generation; python3
stdlib has no AEAD cipher) under a passphrase derived from the encryption
key, plus an HMAC-SHA256 tag over the whole file under a separately
derived MAC key. The tag is verified before any decryption, so a wrong
key or a tampered ciphertext is refused without producing plaintext. The
passphrase reaches openssl over an inherited file descriptor, never argv.
File layout: magic ``ARTEXBK1`` | openssl salted ciphertext | 32-byte tag.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading

DOMAIN = b"artex-backup-manifest-v2\0"
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_KEY_FILE_BYTES = 4096
SIGNATURE_RE = re.compile(rb"hmac_sha256=([0-9a-f]{64})\n\Z")
ENCRYPTION_ALG = "aes-256-ctr+hmac-sha256-etm"
ARTIFACT_MAGIC = b"ARTEXBK1"
TAG_BYTES = 32
CHUNK = 1024 * 1024
PBKDF2_ITER = "1000"

KEY_KINDS = {
    "hmac": ("ARTEX_BACKUP_HMAC_KEY", "ARTEX_BACKUP_HMAC_KEY_FILE", "backup HMAC key"),
    "encryption": (
        "ARTEX_BACKUP_ENCRYPTION_KEY",
        "ARTEX_BACKUP_ENCRYPTION_KEY_FILE",
        "backup encryption key",
    ),
}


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


def read_key_file(path: str, label: str) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ManifestError(f"cannot read {label} file {path}: {exc.strerror}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ManifestError(f"{label} file is not a regular file: {path}")
        if info.st_mode & 0o077:
            raise ManifestError(
                f"{label} file is group/world-accessible (mode {stat.S_IMODE(info.st_mode):04o}): {path}; chmod 600 it"
            )
        if info.st_size > MAX_KEY_FILE_BYTES:
            raise ManifestError(f"{label} file is unexpectedly large: {path}")
        data = os.read(fd, MAX_KEY_FILE_BYTES + 1)
    finally:
        os.close(fd)
    try:
        value = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestError(f"{label} file is not UTF-8 text: {path}") from exc
    return parse_key(value, f"{label} file {path}")


def read_env_assignments(path: str) -> dict[str, str]:
    """Read only the backup-key assignments from .env, without executing it."""
    wanted = {name for kind in KEY_KINDS.values() for name in kind[:2]}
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
        if not sep or name.strip() not in wanted:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        else:
            # Compose/shell-style inline comments need whitespace before #.
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        values[name.strip()] = value
    return values


def check_env_file_permissions(path: str, label: str) -> None:
    try:
        info = os.stat(path)
    except OSError:
        return
    if info.st_mode & 0o077:
        raise ManifestError(
            f"env file holding the {label} is group/world-accessible "
            f"(mode {stat.S_IMODE(info.st_mode):04o}): {path}; chmod 600 it"
        )


def load_key(kind: str, env_file: str, explicit_key_file: str | None) -> bytes:
    key_env, key_file_env, label = KEY_KINDS[kind]
    if explicit_key_file:
        return read_key_file(explicit_key_file, label)

    env_key = os.environ.get(key_env, "").strip()
    env_key_file = os.environ.get(key_file_env, "").strip()
    if env_key and env_key_file:
        raise ManifestError(f"both {key_env} and {key_file_env} are set; configure only one")
    if env_key_file:
        return read_key_file(env_key_file, label)
    if env_key:
        return parse_key(env_key, key_env)

    assignments = read_env_assignments(env_file)
    file_key = assignments.get(key_env, "").strip()
    file_key_path = assignments.get(key_file_env, "").strip()
    if file_key and file_key_path:
        raise ManifestError(f"both {key_env} and {key_file_env} are set in {env_file}; configure only one")
    if file_key or file_key_path:
        check_env_file_permissions(env_file, label)
    if file_key_path:
        return read_key_file(file_key_path, label)
    if file_key:
        return parse_key(file_key, f"{key_env} in {env_file}")

    raise ManifestError(
        f"no {label} configured: set {key_env} (32 bytes, hex or base64; "
        f"openssl rand -hex 32) or {key_file_env} in the environment or {env_file}, "
        "and store the key separately from the backup set"
    )


def load_both_keys(
    env_file: str, hmac_key_file: str | None, enc_key_file: str | None
) -> tuple[bytes, bytes]:
    hmac_key = load_key("hmac", env_file, hmac_key_file)
    enc_key = load_key("encryption", env_file, enc_key_file)
    if hmac.compare_digest(hmac_key, enc_key):
        raise ManifestError(
            "the backup HMAC key and backup encryption key are identical; "
            "generate two different dedicated keys (openssl rand -hex 32 each)"
        )
    return hmac_key, enc_key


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


def check_manifest_shape(lines: list[str]) -> str:
    """Validate format/encryption declarations; return the format."""
    fmt = require_single_field(lines, "format=")
    if fmt not in ("2", "3"):
        raise ManifestError(f"unsupported manifest format={fmt}")
    require_single_field(lines, "hmac_alg=", "hmac-sha256")
    if fmt == "3":
        require_single_field(lines, "encryption_alg=", ENCRYPTION_ALG)
    elif any(line.startswith("encryption_alg=") for line in lines):
        raise ManifestError("format=2 manifest must not declare encryption_alg")
    return fmt


def signature_for(payload: bytes, key: bytes) -> str:
    return hmac.new(key, DOMAIN + payload, hashlib.sha256).hexdigest()


def sign_manifest(path: str, key: bytes) -> None:
    data = read_manifest(path)
    lines = manifest_fields(data)
    if any(line.startswith("hmac_sha256=") for line in lines):
        raise ManifestError("manifest already carries an hmac_sha256 line; refusing to re-sign it")
    check_manifest_shape(lines)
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
    check_manifest_shape(text_lines)
    if key is None:
        raise ManifestError("no backup HMAC key configured")
    expected = signature_for(payload, key)
    actual = match.group(1).decode("ascii")
    if not hmac.compare_digest(expected, actual):
        raise ManifestError(
            "manifest HMAC-SHA256 mismatch (tampered manifest/artifacts or wrong backup HMAC key)"
        )


# --- Artifact encryption (encrypt-then-MAC) ---------------------------------


def _derived(master: bytes, purpose: bytes) -> bytes:
    return hmac.new(master, purpose, hashlib.sha256).digest()


def _openssl() -> str:
    path = shutil.which("openssl")
    if not path:
        raise ManifestError(
            "openssl is required to encrypt/decrypt backup artifacts; "
            "refusing to fall back to plaintext"
        )
    return path


def _run_openssl(decrypt: bool, passphrase: bytes, source, sink,
                 source_len: int | None = None) -> None:
    """Stream source->sink through openssl AES-256-CTR.

    The passphrase is handed over an inherited fd (``-pass fd:<n>``), never
    argv or the environment, so it does not appear in process listings.
    With ``source_len`` only that many bytes are fed (the ciphertext body
    of an artifact, excluding magic and tag), via a writer thread.
    """
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, passphrase + b"\n")
    finally:
        os.close(write_fd)
    cmd = [_openssl(), "enc", "-aes-256-ctr", "-pbkdf2", "-iter", PBKDF2_ITER,
           "-pass", f"fd:{read_fd}"]
    if decrypt:
        cmd.insert(2, "-d")
    writer = None
    stderr_file = tempfile.TemporaryFile()
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if source_len is not None else source,
            stdout=sink, stderr=stderr_file,
            pass_fds=(read_fd,),
        )
        # The child inherited its copy; ours must close or openssl waits.
        os.close(read_fd)
        read_fd = -1
        if source_len is not None:
            def feed() -> None:
                remaining = source_len
                try:
                    while remaining > 0:
                        chunk = source.read(min(CHUNK, remaining))
                        if not chunk:
                            break
                        proc.stdin.write(chunk)
                        remaining -= len(chunk)
                except (BrokenPipeError, OSError, ValueError):
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass

            writer = threading.Thread(target=feed, daemon=True)
            writer.start()
        proc.wait()
        if writer is not None:
            writer.join(timeout=10)
        stderr_file.seek(0)
        stderr = stderr_file.read()
    finally:
        stderr_file.close()
        if read_fd >= 0:
            os.close(read_fd)
    if proc.returncode != 0:
        detail = stderr.decode("utf-8", "replace").strip().splitlines()
        raise ManifestError(
            "openssl artifact cipher failed"
            + (f": {detail[-1]}" if detail else "")
        )


def encrypt_artifact(master: bytes, in_path: str, out_path: str) -> None:
    passphrase = _derived(master, b"artex-backup-encryption-v1").hex().encode("ascii")
    mac_key = _derived(master, b"artex-backup-encryption-mac-v1")
    source = sys.stdin.buffer if in_path == "-" else open(in_path, "rb")
    tmp_path = out_path + ".tmp"
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as sink:
            sink.write(ARTIFACT_MAGIC)
            sink.flush()
            _run_openssl(False, passphrase, source, sink)
        # Tag over magic+ciphertext, appended last (encrypt-then-MAC).
        tag = hmac.new(mac_key, digestmod=hashlib.sha256)
        with open(tmp_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(CHUNK), b""):
                tag.update(chunk)
        with open(tmp_path, "ab") as sink:
            sink.write(tag.digest())
            sink.flush()
            os.fsync(sink.fileno())
        os.replace(tmp_path, out_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    finally:
        if source is not sys.stdin.buffer:
            source.close()


def decrypt_artifact(master: bytes, in_path: str, out_path: str) -> None:
    mac_key = _derived(master, b"artex-backup-encryption-mac-v1")
    try:
        size = os.path.getsize(in_path)
    except OSError as exc:
        raise ManifestError(f"cannot read encrypted artifact {in_path}: {exc.strerror}") from exc
    # magic + openssl "Salted__"+salt header (16) + tag, at minimum.
    if size < len(ARTIFACT_MAGIC) + 16 + TAG_BYTES:
        raise ManifestError(f"encrypted artifact is truncated: {in_path}")
    body_len = size - TAG_BYTES
    tag = hmac.new(mac_key, digestmod=hashlib.sha256)
    with open(in_path, "rb") as handle:
        magic = handle.read(len(ARTIFACT_MAGIC))
        if magic != ARTIFACT_MAGIC:
            raise ManifestError(
                f"artifact is not an encrypted ARTEX backup artifact: {in_path}"
            )
        tag.update(magic)
        remaining = body_len - len(ARTIFACT_MAGIC)
        while remaining > 0:
            chunk = handle.read(min(CHUNK, remaining))
            if not chunk:
                raise ManifestError(f"encrypted artifact is truncated: {in_path}")
            tag.update(chunk)
            remaining -= len(chunk)
        stored_tag = handle.read(TAG_BYTES)
    if not hmac.compare_digest(tag.digest(), stored_tag):
        raise ManifestError(
            "encrypted artifact authentication failed (tampered ciphertext or "
            f"wrong backup encryption key): {in_path}"
        )
    # Tag verified; only now produce plaintext.
    passphrase = _derived(master, b"artex-backup-encryption-v1").hex().encode("ascii")
    with open(in_path, "rb") as handle:
        handle.seek(len(ARTIFACT_MAGIC))
        body = body_len - len(ARTIFACT_MAGIC)
        if out_path == "-":
            _run_openssl(True, passphrase, handle, sys.stdout.buffer, body)
            sys.stdout.buffer.flush()
        else:
            tmp_path = out_path + ".tmp"
            try:
                fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as sink:
                    _run_openssl(True, passphrase, handle, sink, body)
                    sink.flush()
                    os.fsync(sink.fileno())
                os.replace(tmp_path, out_path)
            except BaseException:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=("check-key", "check-enc-key", "check-keys", "sign", "verify",
                 "encrypt", "decrypt"),
    )
    parser.add_argument("--manifest")
    parser.add_argument("--env-file", default=".env")
    parser.add_argument("--key-file", help="HMAC key file")
    parser.add_argument("--enc-key-file", help="encryption key file")
    parser.add_argument("--allow-unsigned-legacy", action="store_true")
    parser.add_argument("--in", dest="in_path")
    parser.add_argument("--out", dest="out_path")
    args = parser.parse_args(argv)

    try:
        if args.command == "check-key":
            load_key("hmac", args.env_file, args.key_file)
            return 0
        if args.command == "check-enc-key":
            load_key("encryption", args.env_file, args.enc_key_file)
            _openssl()
            return 0
        if args.command == "check-keys":
            load_both_keys(args.env_file, args.key_file, args.enc_key_file)
            _openssl()
            return 0
        if args.command in ("encrypt", "decrypt"):
            if not args.in_path or not args.out_path:
                parser.error("--in and --out are required")
            master = load_key("encryption", args.env_file, args.enc_key_file)
            if args.command == "encrypt":
                encrypt_artifact(master, args.in_path, args.out_path)
            else:
                decrypt_artifact(master, args.in_path, args.out_path)
            return 0
        if not args.manifest:
            parser.error("--manifest is required")
        if args.command == "sign":
            sign_manifest(args.manifest, load_key("hmac", args.env_file, args.key_file))
            return 0
        # Load the key lazily only for signed manifests: an explicitly
        # allowed legacy manifest must remain restorable after the key is
        # introduced, while signed manifests without a key still fail
        # closed in verify_manifest/load_key below.
        data = read_manifest(args.manifest)
        signed = bool(data.splitlines() and SIGNATURE_RE.fullmatch(data.splitlines(keepends=True)[-1]))
        key = load_key("hmac", args.env_file, args.key_file) if signed else None
        verify_manifest(args.manifest, key, args.allow_unsigned_legacy)
        return 0
    except ManifestError as exc:
        print(f"backup manifest/encryption: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        # Downstream (e.g. grep -q) closed the stream; not a crypto failure.
        try:
            sys.stdout.close()
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
