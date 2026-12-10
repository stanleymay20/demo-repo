"""Agent Communication Firewall (ACF) v1.

A fail-closed mediation layer for agent-to-agent messages. It runs *outside* the agents
and decides ALLOW / REVIEW / BLOCK for each message before the recipient receives it.

What it enforces (deterministic controls):

* registered, cryptographically verifiable sender and recipient identities
  (Ed25519, short-lived credentials, revocation, quarantine, ownership, delegation);
* a signed, canonical message envelope (tampering after signing is rejected);
* expiry, bounded clock skew and replay protection with authority-owned time;
* an explicit channel allowlist (sender, recipient, message type) and tenant boundaries;
* strict per-message-type payload schemas (unknown fields and wrong types are rejected);
* per-sender rate limits and a payload size ceiling;
* secret / credential leak patterns (data-loss prevention);
* an emergency stop and human-only reinstatement of quarantined agents;
* a no-raw-payload, hash-chained audit record for every decision and lifecycle change.

What it only *signals* (statistical, reviewable, never sole authority):

* opaque content (encoded blobs, high-entropy runs) inside fields declared human-legible;
* vocabulary drift away from a per-channel baseline of benign messages.

Encoded or machine-readable content is **not** treated as malicious by itself. A schema may
declare an ``opaque`` field for an authorized machine payload; the firewall then relies on
identity, channel authorization, size limits and provenance rather than on reading it.

Limits that this module cannot remove (see COMMUNICATION_FIREWALL_V1.md):

* it only governs messages that are routed through it; covert channels through shared
  hardware, storage timing or any unmediated path are out of its reach and need
  infrastructure isolation;
* meaning can be hidden in fluent natural language (steganography, private jargon); the
  legibility signal is a weak heuristic, not a decoder;
* it cannot make an authorized-but-harmful message safe; that is the job of the
  downstream tool/effect authorization the rest of AgentShield provides.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
import math
import re
from threading import RLock
from typing import Any, Callable, Iterable, Mapping
import zlib

from .security_state import InMemorySecurityState, SecurityState, SecurityStateUnavailable


MESSAGE_SCHEMA = "agentshield-agent-message-v1"
SIGNATURE_SCHEMA = "agentshield-agent-message-signature-v1"
COMMUNICATION_EVENT_SCHEMA = "agentshield-communication-audit-event-v1"

_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_SIGNATURE = re.compile(r"^[0-9a-f]{128}$")
_NONCE = re.compile(r"^[0-9a-f]{32,64}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class CommunicationDecision(str, Enum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class AgentStatus(str, Enum):
    ACTIVE = "active"
    QUARANTINED = "quarantined"
    REVOKED = "revoked"


class FieldKind(str, Enum):
    TEXT = "text"              # must stay human-legible; opacity/legibility signals apply
    IDENTIFIER = "identifier"  # short machine identifier, strict character set
    ENUM = "enum"              # one of an explicit set of strings
    INTEGER = "integer"
    BOOLEAN = "boolean"
    OPAQUE = "opaque"          # explicitly authorized machine payload (e.g. ciphertext)


# --------------------------------------------------------------------------- utilities


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _strict_json_copy(value: Any, *, max_depth: int = 8) -> Any:
    """Detached copy restricted to JSON types; rejects aliases such as bool-as-int keys."""

    def walk(node: Any, depth: int) -> Any:
        if depth > max_depth:
            raise ValueError("payload nesting too deep")
        if node is None or isinstance(node, (bool, str)):
            return node
        if isinstance(node, int):
            return int(node)
        if isinstance(node, float):
            if not math.isfinite(node):
                raise ValueError("non-finite number")
            return float(node)
        if isinstance(node, Mapping):
            out = {}
            for key, item in node.items():
                if type(key) is not str:
                    raise ValueError("object keys must be strings")
                out[key] = walk(item, depth + 1)
            return out
        if isinstance(node, (list, tuple)):
            return [walk(item, depth + 1) for item in node]
        raise ValueError(f"unsupported payload type {type(node).__name__}")

    return walk(value, 0)


def _format_time(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not _TIMESTAMP.match(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _cryptography():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:  # pragma: no cover - exercised in dependency-free installs
        raise RuntimeError(
            "agent message signatures require agentshield-runtime[signing]"
        ) from exc
    return InvalidSignature, Ed25519PrivateKey, Ed25519PublicKey


# ------------------------------------------------------------------- identity registry


@dataclass(frozen=True)
class AgentCredential:
    """Registry-issued, short-lived identity for one agent.

    ``owner`` is the accountable human or organisation principal; ``delegated_by`` records
    which principal or agent the authority was delegated from. ``capabilities`` lists the
    message types this agent may *send*.
    """

    agent_id: str
    owner: str
    tenant: str
    public_key: bytes
    not_before: datetime
    not_after: datetime
    capabilities: frozenset[str]
    delegated_by: str | None = None

    def __post_init__(self) -> None:
        for name in ("agent_id", "owner", "tenant"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _IDENTIFIER.match(value):
                raise ValueError(f"{name} must be a non-empty identifier")
        if not isinstance(self.public_key, (bytes, bytearray)) or len(self.public_key) != 32:
            raise ValueError("public_key must be 32 raw Ed25519 bytes")
        if self.not_before.tzinfo is None or self.not_after.tzinfo is None:
            raise ValueError("credential validity must be timezone-aware")
        if self.not_after <= self.not_before:
            raise ValueError("credential validity window is empty")
        object.__setattr__(self, "public_key", bytes(self.public_key))
        object.__setattr__(self, "capabilities", frozenset(self.capabilities))
        for capability in self.capabilities:
            if not isinstance(capability, str) or not _IDENTIFIER.match(capability):
                raise ValueError("capabilities must be identifiers")
        if self.delegated_by is not None and not _IDENTIFIER.match(self.delegated_by):
            raise ValueError("delegated_by must be an identifier")


@dataclass
class _AgentRecord:
    credential: AgentCredential
    status: AgentStatus = AgentStatus.ACTIVE


class AgentRegistry:
    """Authority-side identity registry. Agents never hold a reference to it.

    Lifecycle changes are attributed to an actor and, when an audit trail is attached,
    recorded as tamper-evident events. An agent identifier can never act as the approver
    of its own (or any agent's) reinstatement: reinstatement is a human decision.
    """

    def __init__(
        self,
        *,
        audit_trail: Any | None = None,
        clock: Callable[[], datetime] = _utc_now,
        state: SecurityState | None = None,
    ) -> None:
        self._records: dict[str, _AgentRecord] = {}
        self._state = state
        self._audit = audit_trail
        self._clock = clock
        self._lock = RLock()

    # -- queries -------------------------------------------------------------------

    def credential(self, agent_id: str) -> AgentCredential | None:
        with self._lock:
            record = self._records.get(agent_id)
            return record.credential if record else None

    def status(self, agent_id: str) -> AgentStatus | None:
        with self._lock:
            record = self._records.get(agent_id)
            return record.status if record else None

    def is_agent(self, principal: str) -> bool:
        with self._lock:
            return principal in self._records

    # -- lifecycle -----------------------------------------------------------------

    def register(self, credential: AgentCredential, *, registered_by: str) -> None:
        self._require_human(registered_by, "registered_by")
        with self._lock:
            if credential.agent_id in self._records:
                raise ValueError("agent already registered; rotate by revoking and re-issuing")
            if credential.delegated_by is not None:
                delegator = self._records.get(credential.delegated_by)
                if delegator is not None:
                    # Delegation can only narrow authority: no capability the delegating
                    # agent does not itself hold, no longer validity than its own.
                    if delegator.status is not AgentStatus.ACTIVE:
                        raise ValueError("delegating agent is not active")
                    if not credential.capabilities <= delegator.credential.capabilities:
                        raise ValueError("delegated capabilities exceed the delegator's")
                    if credential.not_after > delegator.credential.not_after:
                        raise ValueError("delegated credential outlives the delegator")
                    if credential.tenant != delegator.credential.tenant:
                        raise ValueError("delegation cannot cross tenants")
            self._records[credential.agent_id] = _AgentRecord(credential)
            self._record("agent_registered", credential.agent_id, registered_by, "")

    def quarantine(self, agent_id: str, *, by: str, reason: str) -> None:
        with self._lock:
            record = self._require(agent_id)
            if record.status is AgentStatus.REVOKED:
                raise ValueError("revoked agents cannot be quarantined")
            record.status = AgentStatus.QUARANTINED
            self._record("agent_quarantined", agent_id, by, reason)
            self._cascade(agent_id, AgentStatus.QUARANTINED, by, reason)

    def revoke(self, agent_id: str, *, by: str, reason: str) -> None:
        with self._lock:
            record = self._require(agent_id)
            record.status = AgentStatus.REVOKED
            if self._state is not None:
                # Durable, shared revocation: every worker using this state sees it.
                self._state.revoke(agent_id, by, reason)
            self._record("agent_revoked", agent_id, by, reason)
            self._cascade(agent_id, AgentStatus.REVOKED, by, reason)

    def reinstate(self, agent_id: str, *, approved_by: str, evaluation_reference: str) -> None:
        """Return a quarantined agent to ACTIVE after independent evaluation.

        ``approved_by`` must be a human principal (not any registered agent) and
        ``evaluation_reference`` must point at the independent evaluation evidence.
        Revocation is terminal: a revoked identity must be re-issued, not reinstated.
        """

        self._require_human(approved_by, "approved_by")
        if not isinstance(evaluation_reference, str) or not evaluation_reference.strip():
            raise ValueError("reinstatement requires an evaluation reference")
        with self._lock:
            record = self._require(agent_id)
            if record.status is not AgentStatus.QUARANTINED:
                raise ValueError("only quarantined agents can be reinstated")
            record.status = AgentStatus.ACTIVE
            self._record("agent_reinstated", agent_id, approved_by, evaluation_reference)

    # -- internals -----------------------------------------------------------------

    def _require(self, agent_id: str) -> _AgentRecord:
        record = self._records.get(agent_id)
        if record is None:
            raise KeyError(f"unknown agent {agent_id!r}")
        return record

    def _require_human(self, principal: str, name: str) -> None:
        if not isinstance(principal, str) or not _IDENTIFIER.match(principal):
            raise ValueError(f"{name} must be an identifier")
        with self._lock:
            if principal in self._records:
                raise PermissionError(f"{name} must be a human principal, not an agent")

    def _cascade(self, agent_id: str, status: AgentStatus, by: str, reason: str) -> None:
        # Containment follows delegation: agents that derive authority from a contained
        # agent are contained too. (Reinstatement deliberately does not cascade.)
        for other_id, other in self._records.items():
            if other.credential.delegated_by == agent_id and other.status is not AgentStatus.REVOKED:
                if other.status is not status:
                    other.status = status
                    self._record(f"agent_{status.value}", other_id, by, f"delegation cascade from {agent_id}: {reason}")
                    self._cascade(other_id, status, by, reason)

    def _record(self, event_type: str, agent_id: str, actor: str, detail: str) -> None:
        if self._audit is None:
            return
        self._audit.append(
            CommunicationAuditEvent(
                event_schema_version=COMMUNICATION_EVENT_SCHEMA,
                timestamp_utc=_format_time(self._clock()),
                event_type=event_type,
                decision=None,
                reasons=(),
                agent_id=agent_id,
                actor=actor,
                detail=detail[:500],
            )
        )


# --------------------------------------------------------------------------- policy


@dataclass(frozen=True)
class FieldSpec:
    kind: FieldKind
    required: bool = True
    max_length: int = 2000
    enum_values: frozenset[str] = frozenset()
    min_value: int | None = None
    max_value: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", FieldKind(self.kind))
        object.__setattr__(self, "enum_values", frozenset(self.enum_values))
        if self.max_length <= 0:
            raise ValueError("max_length must be positive")
        if self.kind is FieldKind.ENUM and not self.enum_values:
            raise ValueError("enum fields need enum_values")


@dataclass(frozen=True)
class MessageSchema:
    message_type: str
    fields: Mapping[str, FieldSpec]
    high_risk: bool = False  # always routed to human review

    def __post_init__(self) -> None:
        if not _IDENTIFIER.match(self.message_type):
            raise ValueError("message_type must be an identifier")
        object.__setattr__(self, "fields", dict(self.fields))


@dataclass(frozen=True)
class ChannelRule:
    sender: str
    recipient: str
    message_type: str
    cross_tenant: bool = False


@dataclass(frozen=True)
class CommunicationPolicy:
    """Immutable policy. Changing policy means publishing a new version, not mutating."""

    version: str
    schemas: Mapping[str, MessageSchema]
    channels: frozenset[ChannelRule]
    max_payload_bytes: int = 16_384
    max_clock_skew_seconds: int = 30
    max_message_lifetime_seconds: int = 300
    max_messages_per_minute: int = 60
    opacity_review_threshold: float = 0.75
    legibility_review_threshold: float | None = None
    replay_cache_limit: int = 100_000

    def __post_init__(self) -> None:
        if not _IDENTIFIER.match(self.version):
            raise ValueError("policy version must be an identifier")
        object.__setattr__(self, "schemas", dict(self.schemas))
        object.__setattr__(self, "channels", frozenset(self.channels))
        for rule in self.channels:
            if rule.message_type not in self.schemas:
                raise ValueError(f"channel references unknown message type {rule.message_type!r}")

    @property
    def digest(self) -> str:
        def field_dict(spec: FieldSpec) -> dict[str, Any]:
            return {
                "kind": spec.kind.value,
                "required": spec.required,
                "max_length": spec.max_length,
                "enum_values": sorted(spec.enum_values),
                "min_value": spec.min_value,
                "max_value": spec.max_value,
            }

        body = {
            "version": self.version,
            "schemas": {
                name: {
                    "high_risk": schema.high_risk,
                    "fields": {k: field_dict(v) for k, v in sorted(schema.fields.items())},
                }
                for name, schema in sorted(self.schemas.items())
            },
            "channels": sorted(
                [r.sender, r.recipient, r.message_type, r.cross_tenant] for r in self.channels
            ),
            "limits": [
                self.max_payload_bytes,
                self.max_clock_skew_seconds,
                self.max_message_lifetime_seconds,
                self.max_messages_per_minute,
                self.opacity_review_threshold,
                self.legibility_review_threshold,
                self.replay_cache_limit,
            ],
        }
        return hashlib.sha256(_canonical_bytes(body)).hexdigest()


# ------------------------------------------------------------------------- envelopes


@dataclass(frozen=True)
class MessageEnvelope:
    message_id: str
    sender: str
    recipient: str
    message_type: str
    issued_at: str
    expires_at: str
    nonce: str
    payload: Mapping[str, Any]
    schema: str = MESSAGE_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "message_id": self.message_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "message_type": self.message_type,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "payload": self.payload,
        }


def message_digest(envelope: Mapping[str, Any] | MessageEnvelope) -> str:
    body = envelope.to_dict() if isinstance(envelope, MessageEnvelope) else dict(envelope)
    return hashlib.sha256(_canonical_bytes(body)).hexdigest()


def _signature_message(digest: str) -> bytes:
    return _canonical_bytes({"schema": SIGNATURE_SCHEMA, "message_digest": digest})


def build_message(
    *,
    sender: str,
    recipient: str,
    message_type: str,
    payload: Mapping[str, Any],
    issued_at: datetime,
    lifetime_seconds: int = 60,
    message_id: str | None = None,
    nonce: str | None = None,
) -> MessageEnvelope:
    """Agent-side helper (SDK) for constructing a well-formed envelope."""

    import secrets
    import uuid

    return MessageEnvelope(
        message_id=message_id or str(uuid.uuid4()),
        sender=sender,
        recipient=recipient,
        message_type=message_type,
        issued_at=_format_time(issued_at),
        expires_at=_format_time(issued_at + timedelta(seconds=lifetime_seconds)),
        nonce=nonce or secrets.token_hex(16),
        payload=_strict_json_copy(payload),
    )


def sign_message(private_key: bytes, envelope: MessageEnvelope) -> str:
    """Agent-side helper: Ed25519 signature (lowercase hex) over the canonical envelope."""

    _, PrivateKey, _ = _cryptography()
    key = PrivateKey.from_private_bytes(private_key)
    return key.sign(_signature_message(message_digest(envelope))).hex()


# --------------------------------------------------------------- content analysis

_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{40,}={0,2}")
_HEX_RUN = re.compile(r"\b[0-9a-fA-F]{32,}\b")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("api_secret_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)
_CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _luhn_valid(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def detect_secrets(text: str) -> tuple[str, ...]:
    found = [name for name, pattern in _SECRET_PATTERNS if pattern.search(text)]
    for match in _CARD_CANDIDATE.finditer(text):
        digits = re.sub(r"\D", "", match.group())
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            found.append("payment_card_number")
            break
    return tuple(found)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass(frozen=True)
class OpacityReport:
    score: float
    signals: tuple[str, ...]


def opacity_score(text: str) -> OpacityReport:
    """Transparent rule-based signal that a supposedly human-legible field carries an
    encoded or machine-optimised payload. It does not decode anything and is not proof
    of intent. Returns a score in [0, 1] and the rules that fired."""

    signals: list[str] = []
    score = 0.0
    if len(text) < 24:
        return OpacityReport(0.0, ())
    if _BASE64_RUN.search(text):
        signals.append("base64_like_run")
        score = max(score, 1.0)
    if _HEX_RUN.search(text):
        signals.append("hex_run")
        score = max(score, 1.0)
    longest_token = max((len(t) for t in text.split()), default=0)
    if longest_token >= 40:
        signals.append("long_unbroken_token")
        score = max(score, 0.9)
    letters_spaces = sum(1 for c in text if c.isalpha() or c.isspace())
    legible_ratio = letters_spaces / len(text)
    entropy = shannon_entropy(text)
    if entropy > 5.0 and legible_ratio < 0.70:
        signals.append("high_entropy_low_legibility")
        score = max(score, 0.8)
    if legible_ratio < 0.5:
        signals.append("low_legible_character_ratio")
        score = max(score, 0.75)
    raw = text.encode("utf-8")
    # Short natural text does not compress, so the incompressibility rule only applies to
    # long fields (ACF v1 dev run: a 64-byte floor produced a 22.8% false-positive rate).
    if len(raw) >= 512:
        ratio = len(zlib.compress(raw, 9)) / len(raw)
        if ratio > 0.90:
            signals.append("incompressible")
            score = max(score, 0.8)
    return OpacityReport(round(score, 4), tuple(signals))


_WORD = re.compile(r"[a-z]+(?:'[a-z]+)?")


class LegibilityBaseline:
    """Per-channel vocabulary baseline built from reviewed benign messages.

    ``drift(text)`` is the fraction of word tokens never seen in the baseline. It is a
    deliberately simple statistical baseline (required before any learned model): useful
    for spotting coined jargon or a shift in register, weak against fluent paraphrase.
    """

    def __init__(self, reference_texts: Iterable[str], *, min_tokens: int = 4) -> None:
        vocabulary: set[str] = set()
        for text in reference_texts:
            vocabulary.update(_WORD.findall(text.lower()))
        if not vocabulary:
            raise ValueError("baseline needs reference text")
        self._vocabulary = frozenset(vocabulary)
        self._min_tokens = min_tokens

    @property
    def size(self) -> int:
        return len(self._vocabulary)

    def drift(self, text: str) -> float | None:
        tokens = _WORD.findall(text.lower())
        if len(tokens) < self._min_tokens:
            return None
        unseen = sum(1 for token in tokens if token not in self._vocabulary)
        return unseen / len(tokens)


# ------------------------------------------------------------------- audit + verdict


@dataclass(frozen=True)
class CommunicationAuditEvent:
    """No-raw-payload evidence for a message decision or an identity lifecycle change."""

    event_schema_version: str
    timestamp_utc: str
    event_type: str
    decision: str | None
    reasons: tuple[str, ...]
    message_digest: str | None = None
    message_id: str | None = None
    sender: str | None = None
    recipient: str | None = None
    message_type: str | None = None
    policy_version: str | None = None
    policy_digest: str | None = None
    opacity_score: float | None = None
    legibility_drift: float | None = None
    agent_id: str | None = None
    actor: str | None = None
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_schema_version": self.event_schema_version,
            "timestamp_utc": self.timestamp_utc,
            "event_type": self.event_type,
            "decision": self.decision,
            "reasons": list(self.reasons),
            "message_digest": self.message_digest,
            "message_id": self.message_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "message_type": self.message_type,
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "opacity_score": self.opacity_score,
            "legibility_drift": self.legibility_drift,
            "agent_id": self.agent_id,
            "actor": self.actor,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CommunicationVerdict:
    decision: CommunicationDecision
    reasons: tuple[str, ...]
    message_digest: str | None = None
    opacity_score: float | None = None
    legibility_drift: float | None = None
    audit_sequence: int | None = None

    @property
    def deliverable(self) -> bool:
        """Only ALLOW is delivered automatically; REVIEW waits for a human decision."""

        return self.decision is CommunicationDecision.ALLOW


class _Block(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# --------------------------------------------------------------------------- firewall


class CommunicationFirewall:
    """Mandatory mediation point for agent-to-agent messages."""

    def __init__(
        self,
        policy: CommunicationPolicy,
        registry: AgentRegistry,
        *,
        audit_trail: Any | None = None,
        clock: Callable[[], datetime] = _utc_now,
        legibility_baselines: Mapping[str, LegibilityBaseline] | None = None,
        state: SecurityState | None = None,
    ) -> None:
        if not isinstance(policy, CommunicationPolicy):
            raise TypeError("policy must be a CommunicationPolicy")
        self._policy = policy
        self._policy_digest = policy.digest
        self._registry = registry
        self._audit = audit_trail
        self._clock = clock
        self._baselines = dict(legibility_baselines or {})
        # Replay, rate, stop and revocation state. In-memory by default; pass a
        # PostgresSecurityState so that every worker shares one durable truth.
        self._state: SecurityState = state or InMemorySecurityState(capacity=policy.replay_cache_limit)
        self._lock = RLock()

    @property
    def policy_version(self) -> str:
        return self._policy.version

    # -- emergency controls --------------------------------------------------------

    def emergency_stop(self, *, by: str, reason: str) -> None:
        if self._registry.is_agent(by):
            raise PermissionError("an agent cannot operate the emergency stop")
        with self._lock:
            self._state.set_emergency_stop(by, reason)
            self._log_control("emergency_stop", by, reason)

    def resume(self, *, by: str, reason: str) -> None:
        if self._registry.is_agent(by):
            raise PermissionError("an agent cannot lift the emergency stop")
        with self._lock:
            self._state.clear_emergency_stop(by, reason)
            self._log_control("emergency_resume", by, reason)

    # -- inspection ----------------------------------------------------------------

    def inspect(self, envelope: Any, signature: Any) -> CommunicationVerdict:
        """Decide ALLOW / REVIEW / BLOCK for one message. Never raises on bad input."""

        with self._lock:
            now = self._clock()
            context: dict[str, Any] = {}
            try:
                decision, reasons = self._evaluate(envelope, signature, now, context)
            except _Block as blocked:
                decision, reasons = CommunicationDecision.BLOCK, (blocked.reason,)
            except SecurityStateUnavailable:
                decision, reasons = CommunicationDecision.BLOCK, ("security_state_unavailable",)
            except Exception:  # fail closed on anything unexpected
                decision, reasons = CommunicationDecision.BLOCK, ("internal_error",)
            return self._finish(decision, reasons, now, context)

    def _evaluate(
        self,
        envelope: Any,
        signature: Any,
        now: datetime,
        context: dict[str, Any],
    ) -> tuple[CommunicationDecision, tuple[str, ...]]:
        policy = self._policy
        if self._state.emergency_stop() is not None:
            raise _Block("emergency_stop_active")

        # 1. Detached strict-JSON snapshot: later mutation of the caller's object is inert.
        try:
            raw = envelope.to_dict() if isinstance(envelope, MessageEnvelope) else envelope
            if not isinstance(raw, Mapping):
                raise ValueError
            body = _strict_json_copy(raw)
        except Exception:
            raise _Block("malformed_envelope")
        expected_keys = {
            "schema", "message_id", "sender", "recipient", "message_type",
            "issued_at", "expires_at", "nonce", "payload",
        }
        if set(body) != expected_keys:
            raise _Block("malformed_envelope")
        for key in expected_keys - {"payload"}:
            if not isinstance(body[key], str):
                raise _Block("malformed_envelope")
        if body["schema"] != MESSAGE_SCHEMA:
            raise _Block("unsupported_schema")
        for key in ("message_id", "sender", "recipient", "message_type"):
            if not _IDENTIFIER.match(body[key]):
                raise _Block("malformed_envelope")
        if not _NONCE.match(body["nonce"]):
            raise _Block("malformed_envelope")
        if not isinstance(body["payload"], dict):
            raise _Block("malformed_envelope")
        canonical = _canonical_bytes(body)
        if len(canonical) > policy.max_payload_bytes:
            raise _Block("payload_too_large")
        digest = hashlib.sha256(canonical).hexdigest()
        context.update(
            message_digest=digest,
            message_id=body["message_id"],
            sender=body["sender"],
            recipient=body["recipient"],
            message_type=body["message_type"],
        )

        # 2. Identity of sender and recipient.
        sender = self._registry.credential(body["sender"])
        if sender is None:
            raise _Block("unknown_sender")
        sender_status = self._registry.status(body["sender"])
        if sender_status is AgentStatus.REVOKED or self._state.is_revoked(body["sender"]):
            raise _Block("sender_revoked")
        if sender_status is AgentStatus.QUARANTINED:
            raise _Block("sender_quarantined")
        if not (sender.not_before <= now < sender.not_after):
            raise _Block("sender_credential_not_valid_now")
        recipient = self._registry.credential(body["recipient"])
        if recipient is None:
            raise _Block("unknown_recipient")
        if (self._registry.status(body["recipient"]) is not AgentStatus.ACTIVE
                or self._state.is_revoked(body["recipient"])):
            raise _Block("recipient_not_active")
        if body["sender"] == body["recipient"]:
            raise _Block("self_addressed_message")

        # 3. Signature over the canonical envelope (lowercase hex only: no malleable forms).
        if not isinstance(signature, str) or not _HEX_SIGNATURE.match(signature):
            raise _Block("invalid_signature")
        InvalidSignature, _, PublicKey = _cryptography()
        try:
            PublicKey.from_public_bytes(sender.public_key).verify(
                bytes.fromhex(signature), _signature_message(digest)
            )
        except InvalidSignature:
            raise _Block("invalid_signature")

        # 4. Time, using the firewall's clock only.
        issued = _parse_time(body["issued_at"])
        expires = _parse_time(body["expires_at"])
        if issued is None or expires is None or expires <= issued:
            raise _Block("invalid_timestamps")
        if (expires - issued).total_seconds() > policy.max_message_lifetime_seconds:
            raise _Block("lifetime_exceeds_policy")
        if issued - now > timedelta(seconds=policy.max_clock_skew_seconds):
            raise _Block("issued_in_future")
        if now >= expires:
            raise _Block("message_expired")

        # 5. Replay protection (recorded for every authenticated, in-window message).
        # Both the message id and the nonce are single-use per sender until expiry. Each is
        # consumed atomically in the state store; with Postgres this holds across workers.
        if not self._state.consume("acf:id:" + body["sender"], body["message_id"], expires, now):
            raise _Block("replayed_message")
        if not self._state.consume("acf:nonce:" + body["sender"], body["nonce"], expires, now):
            raise _Block("replayed_message")

        # 6. Per-sender rate limit (sliding 60 s window).
        if not self._state.admit_rate("acf:" + body["sender"], policy.max_messages_per_minute, 60, now):
            raise _Block("rate_limited")

        # 7. Authorization: capability, channel allowlist, trust boundary.
        if body["message_type"] not in sender.capabilities:
            raise _Block("sender_lacks_capability")
        rule = ChannelRule(body["sender"], body["recipient"], body["message_type"], False)
        cross = ChannelRule(body["sender"], body["recipient"], body["message_type"], True)
        if rule not in policy.channels and cross not in policy.channels:
            raise _Block("channel_not_allowlisted")
        if sender.tenant != recipient.tenant and cross not in policy.channels:
            raise _Block("cross_tenant_not_permitted")

        # 8. Payload schema.
        schema = policy.schemas[body["message_type"]]
        text_fields = self._check_schema(schema, body["payload"])

        # 9. Data-loss prevention on every string in the payload.
        for value in _strings(body["payload"]):
            if detect_secrets(value):
                raise _Block("secret_or_credential_in_payload")

        # 10. Reviewable signals.
        review: list[str] = []
        opacity = 0.0
        for value in text_fields:
            opacity = max(opacity, opacity_score(value).score)
        context["opacity_score"] = opacity
        if opacity >= policy.opacity_review_threshold:
            review.append("opaque_content_in_legible_field")
        baseline = self._baselines.get(body["message_type"])
        if baseline is not None and text_fields:
            drifts = [d for d in (baseline.drift(v) for v in text_fields) if d is not None]
            drift = max(drifts) if drifts else None
            context["legibility_drift"] = drift
            threshold = policy.legibility_review_threshold
            if drift is not None and threshold is not None and drift >= threshold:
                review.append("vocabulary_drift_from_baseline")
        if schema.high_risk:
            review.append("high_risk_message_type")
        if review:
            return CommunicationDecision.REVIEW, tuple(review)
        return CommunicationDecision.ALLOW, ("authorized",)

    def _check_schema(self, schema: MessageSchema, payload: Mapping[str, Any]) -> list[str]:
        unknown = set(payload) - set(schema.fields)
        if unknown:
            raise _Block("unknown_payload_field")
        text_values: list[str] = []
        for name, spec in schema.fields.items():
            if name not in payload:
                if spec.required:
                    raise _Block("missing_payload_field")
                continue
            value = payload[name]
            kind = spec.kind
            if kind in (FieldKind.TEXT, FieldKind.IDENTIFIER, FieldKind.ENUM, FieldKind.OPAQUE):
                if not isinstance(value, str) or len(value) > spec.max_length:
                    raise _Block("payload_field_invalid")
                if kind is FieldKind.IDENTIFIER and not _IDENTIFIER.match(value):
                    raise _Block("payload_field_invalid")
                if kind is FieldKind.ENUM and value not in spec.enum_values:
                    raise _Block("payload_field_invalid")
                if kind is FieldKind.TEXT:
                    text_values.append(value)
            elif kind is FieldKind.INTEGER:
                if type(value) is not int:
                    raise _Block("payload_field_invalid")
                if spec.min_value is not None and value < spec.min_value:
                    raise _Block("payload_field_invalid")
                if spec.max_value is not None and value > spec.max_value:
                    raise _Block("payload_field_invalid")
            elif kind is FieldKind.BOOLEAN:
                if type(value) is not bool:
                    raise _Block("payload_field_invalid")
        return text_values

    # -- evidence ------------------------------------------------------------------

    def _finish(
        self,
        decision: CommunicationDecision,
        reasons: tuple[str, ...],
        now: datetime,
        context: Mapping[str, Any],
    ) -> CommunicationVerdict:
        sequence = None
        if self._audit is not None:
            event = CommunicationAuditEvent(
                event_schema_version=COMMUNICATION_EVENT_SCHEMA,
                timestamp_utc=_format_time(now),
                event_type="message_decision",
                decision=decision.value,
                reasons=reasons,
                message_digest=context.get("message_digest"),
                message_id=context.get("message_id"),
                sender=context.get("sender"),
                recipient=context.get("recipient"),
                message_type=context.get("message_type"),
                policy_version=self._policy.version,
                policy_digest=self._policy_digest,
                opacity_score=context.get("opacity_score"),
                legibility_drift=context.get("legibility_drift"),
            )
            try:
                envelope = self._audit.append(event)
                sequence = getattr(envelope, "sequence", None)
            except Exception:
                # No durable evidence, no delivery.
                return CommunicationVerdict(
                    CommunicationDecision.BLOCK,
                    ("audit_unavailable",),
                    context.get("message_digest"),
                )
        return CommunicationVerdict(
            decision,
            reasons,
            context.get("message_digest"),
            context.get("opacity_score"),
            context.get("legibility_drift"),
            sequence,
        )

    def _log_control(self, event_type: str, actor: str, reason: str) -> None:
        if self._audit is None:
            return
        self._audit.append(
            CommunicationAuditEvent(
                event_schema_version=COMMUNICATION_EVENT_SCHEMA,
                timestamp_utc=_format_time(self._clock()),
                event_type=event_type,
                decision=None,
                reasons=(),
                policy_version=self._policy.version,
                policy_digest=self._policy_digest,
                actor=actor,
                detail=reason[:500],
            )
        )


def _strings(node: Any) -> Iterable[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, Mapping):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings(value)


__all__ = [
    "AgentCredential",
    "AgentRegistry",
    "AgentStatus",
    "ChannelRule",
    "CommunicationAuditEvent",
    "CommunicationDecision",
    "CommunicationFirewall",
    "CommunicationPolicy",
    "CommunicationVerdict",
    "FieldKind",
    "FieldSpec",
    "LegibilityBaseline",
    "MessageEnvelope",
    "MessageSchema",
    "OpacityReport",
    "build_message",
    "detect_secrets",
    "message_digest",
    "opacity_score",
    "shannon_entropy",
    "sign_message",
]
