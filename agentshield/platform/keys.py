"""Key lifecycle for AgentShield evidence and authority keys (finding N15).

What this adds over raw ``{key_id: bytes}`` maps:

* **Roles.** Every public key is registered for exactly one role (audit, review,
  evaluation, agent). The same key material cannot be registered twice, so one key cannot
  silently serve as both the audit signer and the review approver.
* **Validity windows.** A key verifies only records whose signed timestamp falls inside
  its window. Rotation closes the old key's window and opens a new one.
* **Revocation with compromise cut-over.** Retiring a key (planned) keeps records signed
  before the retirement valid. Revoking a *compromised* key keeps only records up to a
  sequence that an external anchor proves existed before the compromise
  (``accepted_through_sequence`` per stream); a stolen key cannot backdate new records.
* **Encrypted private-key storage.** ``EncryptedKeyStore`` keeps PKCS#8 keys encrypted
  with a passphrase, in a 0700 directory with 0600 files, and refuses to load keys whose
  files other users can read.
* **No secrets in output.** Private material is wrapped so ``repr``/``str`` never show
  it, and ``RedactingFilter`` scrubs key material, tokens and DSN passwords from logs.

Out of scope (deployment): an HSM/KMS boundary and authenticated key distribution. The
keyring is a signed or otherwise authenticated configuration artefact in production.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
import json
import logging
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping

from .audit import AuditEnvelope, AuditVerificationStatus, Ed25519AuditVerifier

_ID = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")


class KeyRole(str, Enum):
    AUDIT = "audit"
    REVIEW = "review"
    EVALUATION = "evaluation"
    AGENT = "agent"


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("key times must be timezone-aware")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class PublicKeyRecord:
    key_id: str
    role: KeyRole
    public_key: bytes
    not_before: datetime
    not_after: datetime
    revoked_at: datetime | None = None
    compromised: bool = False
    accepted_through_sequence: Mapping[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not _ID.match(self.key_id):
            raise ValueError("key_id must be an identifier")
        object.__setattr__(self, "role", KeyRole(self.role))
        if not isinstance(self.public_key, (bytes, bytearray)) or len(self.public_key) != 32:
            raise ValueError("public_key must be 32 raw Ed25519 bytes")
        object.__setattr__(self, "public_key", bytes(self.public_key))
        object.__setattr__(self, "not_before", _utc(self.not_before))
        object.__setattr__(self, "not_after", _utc(self.not_after))
        if self.not_after <= self.not_before:
            raise ValueError("empty validity window")
        if self.revoked_at is not None:
            object.__setattr__(self, "revoked_at", _utc(self.revoked_at))
        object.__setattr__(self, "accepted_through_sequence", dict(self.accepted_through_sequence))

    def accepts(self, signed_at: datetime | None, *, stream_id: str | None, sequence: int) -> bool:
        if signed_at is None:
            return False
        if not (self.not_before <= signed_at < self.not_after):
            return False
        if self.revoked_at is None:
            return True
        if self.compromised:
            # Only records an external anchor proves existed before the compromise.
            limit = self.accepted_through_sequence.get(stream_id or "", -1)
            return sequence <= limit
        return signed_at < self.revoked_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id, "role": self.role.value, "public_key": self.public_key.hex(),
            "not_before": self.not_before.isoformat(), "not_after": self.not_after.isoformat(),
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "compromised": self.compromised, "accepted_through_sequence": dict(self.accepted_through_sequence),
        }


class Keyring:
    """Public trust anchors with roles, windows and revocation. Holds no private keys."""

    def __init__(self, records: list[PublicKeyRecord] | None = None) -> None:
        self._records: dict[str, PublicKeyRecord] = {}
        for r in records or []:
            self.add(r)

    def add(self, record: PublicKeyRecord) -> None:
        if record.key_id in self._records:
            raise ValueError("key_id already registered")
        if any(r.public_key == record.public_key for r in self._records.values()):
            raise ValueError("this key material is already registered (role separation)")
        self._records[record.key_id] = record

    def get(self, key_id: str) -> PublicKeyRecord | None:
        return self._records.get(key_id)

    def retire(self, key_id: str, *, at: datetime) -> None:
        r = self._records[key_id]
        self._records[key_id] = replace(r, revoked_at=_utc(at), compromised=False)

    def revoke_compromised(self, key_id: str, *, at: datetime,
                           accepted_through_sequence: Mapping[str, int] | None = None) -> None:
        r = self._records[key_id]
        self._records[key_id] = replace(r, revoked_at=_utc(at), compromised=True,
                                        accepted_through_sequence=dict(accepted_through_sequence or {}))

    def rotate(self, old_key_id: str, new: PublicKeyRecord, *, at: datetime) -> None:
        old = self._records[old_key_id]
        if new.role is not old.role:
            raise ValueError("rotation must keep the role")
        self.add(new)
        self.retire(old_key_id, at=at)

    def public_keys(self, role: KeyRole, *, at: datetime | None = None) -> dict[str, bytes]:
        """Keys of ``role`` usable at ``at`` (or all of the role, for chain verification)."""

        out = {}
        moment = _utc(at) if at is not None else None
        for r in self._records.values():
            if r.role is not KeyRole(role):
                continue
            if moment is not None:
                if not (r.not_before <= moment < r.not_after):
                    continue
                if r.revoked_at is not None and (r.compromised or moment >= r.revoked_at):
                    continue
            out[r.key_id] = r.public_key
        return out

    def to_json(self) -> str:
        return json.dumps([r.to_dict() for r in self._records.values()], indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Keyring":
        records = []
        for d in json.loads(text):
            records.append(PublicKeyRecord(
                key_id=d["key_id"], role=KeyRole(d["role"]), public_key=bytes.fromhex(d["public_key"]),
                not_before=datetime.fromisoformat(d["not_before"]), not_after=datetime.fromisoformat(d["not_after"]),
                revoked_at=datetime.fromisoformat(d["revoked_at"]) if d.get("revoked_at") else None,
                compromised=bool(d.get("compromised")),
                accepted_through_sequence={k: int(v) for k, v in (d.get("accepted_through_sequence") or {}).items()}))
        return cls(records)


def _event_time(event: Any) -> datetime | None:
    value = event.to_dict() if hasattr(event, "to_dict") else event
    ts = value.get("timestamp_utc") if isinstance(value, Mapping) else None
    if not isinstance(ts, str):
        return None
    try:
        parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else None


class KeyringAuditVerifier:
    """Audit-chain verifier that enforces key role, validity window and revocation.

    The signed event timestamp selects the key window; because a compromised key could
    sign any timestamp, compromised keys are trusted only up to an anchored sequence.
    """

    def __init__(self, keyring: Keyring, *, stream_id: str | None = None) -> None:
        self._keyring = keyring
        self._stream_id = stream_id
        keys = keyring.public_keys(KeyRole.AUDIT)
        if not keys:
            raise ValueError("keyring has no audit keys")
        self._inner = Ed25519AuditVerifier(keys)

    def verify(self, envelope: AuditEnvelope, event: Any, *, previous: AuditEnvelope | None = None):
        record = self._keyring.get(envelope.key_id)
        if record is None or record.role is not KeyRole.AUDIT:
            return AuditVerificationStatus.UNKNOWN_KEY
        status = self._inner.verify(envelope, event, previous=previous)
        if status is not AuditVerificationStatus.VALID:
            return status
        if not record.accepts(_event_time(event), stream_id=self._stream_id, sequence=envelope.sequence):
            return AuditVerificationStatus.KEY_NOT_VALID
        return status


# --------------------------------------------------------------------------- private keys

class PrivateKeyMaterial:
    """Raw private key bytes that never appear in repr/str/format output."""

    __slots__ = ("_value",)

    def __init__(self, value: bytes) -> None:
        if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
            raise ValueError("Ed25519 private keys are 32 bytes")
        self._value = bytes(value)

    def reveal(self) -> bytes:
        return self._value

    def __repr__(self) -> str:
        return "PrivateKeyMaterial(<redacted>)"

    __str__ = __repr__

    def __format__(self, spec: str) -> str:
        return "<redacted>"

    def __reduce__(self):  # never pickled into logs, caches or crash dumps
        raise TypeError("private key material cannot be pickled")


class KeyStoreError(PermissionError):
    pass


class EncryptedKeyStore:
    """Passphrase-encrypted PKCS#8 Ed25519 keys on disk, owner-only permissions."""

    def __init__(self, directory: Path, passphrase: bytes) -> None:
        if not isinstance(passphrase, (bytes, bytearray)) or len(passphrase) < 16:
            raise ValueError("passphrase must be at least 16 bytes (supply it from a secret store)")
        self._dir = Path(directory)
        self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._check(self._dir, directory=True)
        self._pass = bytes(passphrase)

    def __repr__(self) -> str:
        return f"EncryptedKeyStore({str(self._dir)!r}, passphrase=<redacted>)"

    @staticmethod
    def _check(path: Path, *, directory: bool) -> None:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise KeyStoreError("key store paths must not be symlinks")
        if st.st_uid != os.geteuid():
            raise KeyStoreError("key store must be owned by the current user")
        if st.st_mode & 0o077:
            raise KeyStoreError("key store must not be readable by group or others")

    def _path(self, key_id: str) -> Path:
        if not _ID.match(key_id):
            raise ValueError("invalid key id")
        return self._dir / f"{key_id}.pem"

    def generate(self, key_id: str) -> bytes:
        """Create and store a new key; return its public key."""

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        path = self._path(key_id)
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(self._pass))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
        return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def load(self, key_id: str) -> PrivateKeyMaterial:
        from cryptography.hazmat.primitives import serialization

        path = self._path(key_id)
        self._check(self._dir, directory=True)
        self._check(path, directory=False)
        try:
            key = serialization.load_pem_private_key(path.read_bytes(), password=self._pass)
        except ValueError as exc:
            raise KeyStoreError("key could not be decrypted") from None
        raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
        return PrivateKeyMaterial(raw)

    def destroy(self, key_id: str) -> None:
        path = self._path(key_id)
        size = path.stat().st_size
        with open(path, "r+b") as fh:  # best-effort overwrite; SSD/FS semantics may keep copies
            fh.write(os.urandom(size))
            fh.flush()
            os.fsync(fh.fileno())
        path.unlink()


# --------------------------------------------------------------------------- redaction

_REDACTIONS = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "<redacted-private-key>"),
    (re.compile(r"(postgres(?:ql)?://[^:/\s]+:)[^@\s]+@"), r"\1<redacted>@"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "<redacted-aws-key>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "<redacted-token>"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "<redacted-token>"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "<redacted-jwt>"),
    (re.compile(r"(?i)\b(passphrase|password|secret|private_key)\s*[=:]\s*\S+"), r"\1=<redacted>"),
)


def redact(text: str) -> str:
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


class RedactingFilter(logging.Filter):
    """Attach to handlers so secrets never reach log output."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)
        record.msg = redact(message)
        record.args = None
        return True


__all__ = ["EncryptedKeyStore", "KeyRole", "KeyStoreError", "Keyring", "KeyringAuditVerifier",
           "PrivateKeyMaterial", "PublicKeyRecord", "RedactingFilter", "redact"]
