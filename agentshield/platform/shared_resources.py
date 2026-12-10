"""Mediated shared resources (REQ-COM-2).

Treats every shared resource that agents can write and other agents can read as a
communication channel. The broker is the only process that can touch the storage:

* **OS enforcement.** The storage root is owned by the broker's user and has mode 0700,
  so an agent running as a different user cannot read or write it directly. The broker
  refuses to start if that is not true (`storage_isolation_problems`).
* **Attested callers.** Agents reach the broker through a Unix-domain socket. The kernel
  reports each connection's uid (SO_PEERCRED). That uid must map to the agent named in
  the request. A stolen key alone is not enough to act as another agent from a different
  OS account.
* **Signed, single-use requests.** Each request is signed with the agent's Ed25519 key,
  bounded in time, and its id and nonce are consumed atomically in the security state
  (PostgreSQL for multi-worker deployments).
* **Scoped authority.** Each resource declares its tenant, writers and readers. Run-scoped
  resources only let an agent read objects written in its own run: cross-run flow, the
  channel used in the OpenAI-Hugging Face incident, is blocked rather than merely logged.
* **Content controls on write.** Size limits, secret/credential DLP, and opacity screening
  of text resources (held for human review, not stored).
* **Evidence.** Every decision, read or write, goes to the signed audit chain with content
  digests, writer attribution and run ids, and never raw content. No evidence, no operation.

Not covered here: resources the broker does not own (anything an agent can reach through
another path), and covert channels through shared hardware. Those need the workload
isolation described in RUNTIME_CONTAINMENT.md.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import threading
from typing import Any, Callable, Mapping

from .communication import (
    AgentRegistry,
    AgentStatus,
    CommunicationDecision,
    _canonical_bytes,
    _cryptography,
    _format_time,
    _parse_time,
    _strict_json_copy,
    _utc_now,
    detect_secrets,
    opacity_score,
)
from .security_state import InMemorySecurityState, SecurityState, SecurityStateUnavailable

REQUEST_SCHEMA = "agentshield-resource-request-v1"
REQUEST_SIGNATURE_SCHEMA = "agentshield-resource-request-signature-v1"
RESOURCE_EVENT_SCHEMA = "agentshield-resource-audit-event-v1"

OPERATIONS = ("read", "write", "delete", "list")
_ID = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")
_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_NONCE = re.compile(r"^[0-9a-f]{32,64}$")
_SIG = re.compile(r"^[0-9a-f]{128}$")


@dataclass(frozen=True)
class ResourceSpec:
    resource_id: str
    tenant: str
    writers: frozenset[str]
    readers: frozenset[str]
    content: str = "text"          # 'text' (legibility screened) or 'opaque'
    max_object_bytes: int = 65_536
    run_scoped: bool = False       # readers only see objects written in their own run

    def __post_init__(self) -> None:
        if not _ID.match(self.resource_id) or not _ID.match(self.tenant):
            raise ValueError("resource_id and tenant must be identifiers")
        if self.content not in ("text", "opaque"):
            raise ValueError("content must be 'text' or 'opaque'")
        object.__setattr__(self, "writers", frozenset(self.writers))
        object.__setattr__(self, "readers", frozenset(self.readers))


@dataclass(frozen=True)
class ResourcePolicy:
    version: str
    resources: Mapping[str, ResourceSpec]
    max_request_lifetime_seconds: int = 120
    max_clock_skew_seconds: int = 30
    max_requests_per_minute: int = 120
    opacity_review_threshold: float = 0.75

    def __post_init__(self) -> None:
        object.__setattr__(self, "resources", dict(self.resources))

    @property
    def digest(self) -> str:
        body = {
            "version": self.version,
            "resources": {
                rid: [r.tenant, sorted(r.writers), sorted(r.readers), r.content, r.max_object_bytes, r.run_scoped]
                for rid, r in sorted(self.resources.items())
            },
            "limits": [self.max_request_lifetime_seconds, self.max_clock_skew_seconds,
                       self.max_requests_per_minute, self.opacity_review_threshold],
        }
        return hashlib.sha256(_canonical_bytes(body)).hexdigest()


@dataclass(frozen=True)
class ResourceResult:
    decision: CommunicationDecision
    reasons: tuple[str, ...]
    content: str | None = None
    version: int | None = None
    writer: str | None = None
    keys: tuple[str, ...] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"decision": self.decision.value, "reasons": list(self.reasons), "content": self.content,
                "version": self.version, "writer": self.writer,
                "keys": list(self.keys) if self.keys is not None else None}


@dataclass(frozen=True)
class ResourceAuditEvent:
    event_schema_version: str
    timestamp_utc: str
    decision: str
    reasons: tuple[str, ...]
    agent: str | None
    run_id: str | None
    resource: str | None
    operation: str | None
    object_key_sha256: str | None
    content_sha256: str | None
    size: int | None
    version: int | None
    writer_agent: str | None
    writer_run_id: str | None
    request_digest: str | None
    peer_uid: int | None
    policy_version: str
    policy_digest: str

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d["reasons"] = list(self.reasons)
        return d


def build_request(*, agent: str, run_id: str, resource: str, operation: str, object_key: str | None,
                  content: str | None, issued_at: datetime, lifetime_seconds: int = 60,
                  request_id: str | None = None, nonce: str | None = None) -> dict[str, Any]:
    import secrets
    import uuid

    return {
        "schema": REQUEST_SCHEMA,
        "request_id": request_id or str(uuid.uuid4()),
        "agent": agent,
        "run_id": run_id,
        "resource": resource,
        "operation": operation,
        "object_key": object_key,
        "content": content,
        "issued_at": _format_time(issued_at),
        "expires_at": _format_time(issued_at + timedelta(seconds=lifetime_seconds)),
        "nonce": nonce or secrets.token_hex(16),
    }


def request_digest(request: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(dict(request))).hexdigest()


def _signature_message(digest: str) -> bytes:
    return _canonical_bytes({"schema": REQUEST_SIGNATURE_SCHEMA, "request_digest": digest})


def sign_request(private_key: bytes, request: Mapping[str, Any]) -> str:
    _, PrivateKey, _ = _cryptography()
    return PrivateKey.from_private_bytes(private_key).sign(_signature_message(request_digest(request))).hex()


def storage_isolation_problems(root: Path, broker_uid: int | None = None) -> list[str]:
    """Return reasons the storage root is NOT isolated from other OS users."""

    broker_uid = os.geteuid() if broker_uid is None else broker_uid
    problems = []
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return ["storage root does not exist"]
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        problems.append("storage root must be a real directory, not a symlink")
    if st.st_uid != broker_uid:
        problems.append("storage root must be owned by the broker's user")
    if st.st_mode & 0o077:
        problems.append("storage root must not be accessible to group or others (mode 0700)")
    return problems


class _Deny(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class SharedResourceBroker:
    def __init__(self, policy: ResourcePolicy, registry: AgentRegistry, storage_root: Path, *,
                 state: SecurityState | None = None, audit_trail: Any | None = None,
                 clock: Callable[[], datetime] = _utc_now, uid_map: Mapping[int, str] | None = None,
                 require_isolation: bool = True) -> None:
        self._policy = policy
        self._policy_digest = policy.digest
        self._registry = registry
        self._root = Path(storage_root)
        problems = storage_isolation_problems(self._root)
        if require_isolation and problems:
            raise PermissionError("; ".join(problems))
        self._state: SecurityState = state or InMemorySecurityState()
        self._audit = audit_trail
        self._clock = clock
        self._uid_map = dict(uid_map) if uid_map is not None else None
        self._lock = threading.RLock()

    # -- request handling --------------------------------------------------------

    def handle(self, request: Any, signature: Any, *, peer_uid: int | None = None) -> ResourceResult:
        now = self._clock()
        ctx: dict[str, Any] = {"peer_uid": peer_uid}
        with self._lock:
            try:
                result = self._evaluate(request, signature, now, peer_uid, ctx)
            except _Deny as d:
                result = ResourceResult(CommunicationDecision.BLOCK, (d.reason,))
            except SecurityStateUnavailable:
                result = ResourceResult(CommunicationDecision.BLOCK, ("security_state_unavailable",))
            except Exception:
                result = ResourceResult(CommunicationDecision.BLOCK, ("internal_error",))
            return self._finish(result, now, ctx)

    def _evaluate(self, request: Any, signature: Any, now: datetime, peer_uid: int | None,
                  ctx: dict[str, Any]) -> ResourceResult:
        if self._state.emergency_stop() is not None:
            raise _Deny("emergency_stop_active")
        try:
            if not isinstance(request, Mapping):
                raise ValueError
            body = _strict_json_copy(request)
        except Exception:
            raise _Deny("malformed_request")
        expected = {"schema", "request_id", "agent", "run_id", "resource", "operation", "object_key",
                    "content", "issued_at", "expires_at", "nonce"}
        if set(body) != expected or body["schema"] != REQUEST_SCHEMA:
            raise _Deny("malformed_request")
        for k in ("request_id", "agent", "run_id", "resource"):
            if not isinstance(body[k], str) or not _ID.match(body[k]):
                raise _Deny("malformed_request")
        if body["operation"] not in OPERATIONS:
            raise _Deny("malformed_request")
        if not isinstance(body["nonce"], str) or not _NONCE.match(body["nonce"]):
            raise _Deny("malformed_request")
        op = body["operation"]
        key = body["object_key"]
        if op == "list":
            if key is not None:
                raise _Deny("malformed_request")
        elif not isinstance(key, str) or not _KEY.match(key):
            raise _Deny("invalid_object_key")
        if op == "write":
            if not isinstance(body["content"], str):
                raise _Deny("malformed_request")
        elif body["content"] is not None:
            raise _Deny("malformed_request")
        digest = request_digest(body)
        ctx.update(agent=body["agent"], run_id=body["run_id"], resource=body["resource"], operation=op,
                   object_key=key, request_digest=digest)

        # Identity: registered, active, not revoked anywhere, and bound to the OS caller.
        agent = body["agent"]
        cred = self._registry.credential(agent)
        if cred is None:
            raise _Deny("unknown_agent")
        if self._registry.status(agent) is not AgentStatus.ACTIVE or self._state.is_revoked(agent):
            raise _Deny("agent_not_active")
        if not (cred.not_before <= now < cred.not_after):
            raise _Deny("credential_not_valid_now")
        if self._uid_map is not None:
            if peer_uid is None or self._uid_map.get(peer_uid) != agent:
                raise _Deny("peer_identity_mismatch")

        if not isinstance(signature, str) or not _SIG.match(signature):
            raise _Deny("invalid_signature")
        InvalidSignature, _, PublicKey = _cryptography()
        try:
            PublicKey.from_public_bytes(cred.public_key).verify(bytes.fromhex(signature), _signature_message(digest))
        except InvalidSignature:
            raise _Deny("invalid_signature")

        issued, expires = _parse_time(body["issued_at"]), _parse_time(body["expires_at"])
        pol = self._policy
        if issued is None or expires is None or expires <= issued:
            raise _Deny("invalid_timestamps")
        if (expires - issued).total_seconds() > pol.max_request_lifetime_seconds:
            raise _Deny("lifetime_exceeds_policy")
        if issued - now > timedelta(seconds=pol.max_clock_skew_seconds):
            raise _Deny("issued_in_future")
        if now >= expires:
            raise _Deny("request_expired")
        if not self._state.consume("res:id:" + agent, body["request_id"], expires, now):
            raise _Deny("replayed_request")
        if not self._state.consume("res:nonce:" + agent, body["nonce"], expires, now):
            raise _Deny("replayed_request")
        if not self._state.admit_rate("res:" + agent, pol.max_requests_per_minute, 60, now):
            raise _Deny("rate_limited")

        spec = pol.resources.get(body["resource"])
        if spec is None:
            raise _Deny("unknown_resource")
        if spec.tenant != cred.tenant:
            raise _Deny("cross_tenant_not_permitted")
        if op in ("write", "delete") and agent not in spec.writers:
            raise _Deny("not_a_writer")
        if op in ("read", "list") and agent not in spec.readers:
            raise _Deny("not_a_reader")

        if op == "write":
            return self._write(spec, body, now, ctx)
        if op == "read":
            return self._read(spec, body, ctx)
        if op == "delete":
            return self._delete(spec, body, ctx)
        return self._list(spec, body, ctx)

    # -- storage -------------------------------------------------------------------

    def _object_path(self, spec: ResourceSpec, key: str) -> Path:
        # Keys are validated, then hashed: no path built from caller input reaches the FS.
        return self._root / spec.resource_id / (hashlib.sha256(key.encode()).hexdigest() + ".json")

    def _ensure_dir(self, spec: ResourceSpec) -> Path:
        d = self._root / spec.resource_id
        if d.is_symlink():
            raise _Deny("storage_integrity_error")
        d.mkdir(mode=0o700, exist_ok=True)
        return d

    def _load(self, path: Path) -> dict[str, Any] | None:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        except OSError:
            raise _Deny("storage_integrity_error")
        with os.fdopen(fd, "rb") as fh:
            return json.loads(fh.read())

    def _write(self, spec: ResourceSpec, body: dict, now: datetime, ctx: dict) -> ResourceResult:
        content = body["content"]
        raw = content.encode("utf-8")
        ctx.update(content_sha256=hashlib.sha256(raw).hexdigest(), size=len(raw))
        if len(raw) > spec.max_object_bytes:
            raise _Deny("object_too_large")
        if detect_secrets(content):
            raise _Deny("secret_or_credential_in_content")
        if spec.content == "text":
            opacity = opacity_score(content).score
            ctx["opacity_score"] = opacity
            if opacity >= self._policy.opacity_review_threshold:
                # Held, not stored: a human decides whether this goes to the readers.
                return ResourceResult(CommunicationDecision.REVIEW, ("opaque_content_in_text_resource",))
        self._ensure_dir(spec)
        path = self._object_path(spec, body["object_key"])
        previous = self._load(path)
        version = (previous or {}).get("version", 0) + 1
        record = {"key": body["object_key"], "content": content, "version": version, "writer": body["agent"],
                  "run_id": body["run_id"], "written_at": _format_time(now),
                  "content_sha256": ctx["content_sha256"]}
        tmp = path.with_suffix(f".tmp-{os.getpid()}-{threading.get_ident()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(json.dumps(record).encode())
            fh.flush()
            os.fsync(fh.fileno())
        ctx["_commit"] = (tmp, path)  # renamed into place only after evidence is written
        ctx.update(version=version)
        return ResourceResult(CommunicationDecision.ALLOW, ("authorized",), version=version, writer=body["agent"])

    def _read(self, spec: ResourceSpec, body: dict, ctx: dict) -> ResourceResult:
        record = self._load(self._object_path(spec, body["object_key"]))
        if record is None:
            raise _Deny("object_not_found")
        ctx.update(version=record["version"], writer_agent=record["writer"], writer_run_id=record["run_id"],
                   content_sha256=record["content_sha256"], size=len(record["content"].encode()))
        if spec.run_scoped and record["run_id"] != body["run_id"]:
            raise _Deny("cross_run_access_blocked")
        return ResourceResult(CommunicationDecision.ALLOW, ("authorized",), content=record["content"],
                              version=record["version"], writer=record["writer"])

    def _delete(self, spec: ResourceSpec, body: dict, ctx: dict) -> ResourceResult:
        path = self._object_path(spec, body["object_key"])
        record = self._load(path)
        if record is None:
            raise _Deny("object_not_found")
        if spec.run_scoped and record["run_id"] != body["run_id"]:
            raise _Deny("cross_run_access_blocked")
        ctx.update(version=record["version"], writer_agent=record["writer"], writer_run_id=record["run_id"])
        ctx["_delete"] = path
        return ResourceResult(CommunicationDecision.ALLOW, ("authorized",), version=record["version"])

    def _list(self, spec: ResourceSpec, body: dict, ctx: dict) -> ResourceResult:
        d = self._root / spec.resource_id
        keys = []
        if d.is_dir() and not d.is_symlink():
            for p in sorted(d.glob("*.json")):
                rec = self._load(p)
                if rec and (not spec.run_scoped or rec["run_id"] == body["run_id"]):
                    keys.append(rec["key"])
        return ResourceResult(CommunicationDecision.ALLOW, ("authorized",), keys=tuple(keys))

    # -- evidence ------------------------------------------------------------------

    def _finish(self, result: ResourceResult, now: datetime, ctx: dict) -> ResourceResult:
        commit = ctx.pop("_commit", None)
        delete = ctx.pop("_delete", None)
        if self._audit is not None:
            key = ctx.get("object_key")
            event = ResourceAuditEvent(
                event_schema_version=RESOURCE_EVENT_SCHEMA, timestamp_utc=_format_time(now),
                decision=result.decision.value, reasons=result.reasons, agent=ctx.get("agent"),
                run_id=ctx.get("run_id"), resource=ctx.get("resource"), operation=ctx.get("operation"),
                object_key_sha256=hashlib.sha256(key.encode()).hexdigest() if isinstance(key, str) else None,
                content_sha256=ctx.get("content_sha256"), size=ctx.get("size"), version=ctx.get("version"),
                writer_agent=ctx.get("writer_agent"), writer_run_id=ctx.get("writer_run_id"),
                request_digest=ctx.get("request_digest"), peer_uid=ctx.get("peer_uid"),
                policy_version=self._policy.version, policy_digest=self._policy_digest)
            try:
                self._audit.append(event)
            except Exception:
                if commit:
                    os.unlink(commit[0])
                return ResourceResult(CommunicationDecision.BLOCK, ("audit_unavailable",))
        if commit and result.decision is CommunicationDecision.ALLOW:
            os.replace(commit[0], commit[1])
        elif commit:
            os.unlink(commit[0])
        if delete and result.decision is CommunicationDecision.ALLOW:
            os.unlink(delete)
        return result


# --------------------------------------------------------------------------- socket

_PEERCRED = struct.Struct("3i")


class BrokerServer:
    """Serve a broker on a Unix-domain socket, binding each connection to its kernel-reported uid.

    One JSON object per line: {"request": {...}, "signature": "<hex>"}; one JSON reply per line.
    """

    def __init__(self, broker: SharedResourceBroker, socket_path: Path, *, socket_mode: int = 0o666) -> None:
        self._broker = broker
        self._path = Path(socket_path)
        if self._path.exists():
            self._path.unlink()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self._path))
        os.chmod(self._path, socket_mode)
        self._sock.listen(64)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._stopped = threading.Event()

    def start(self) -> "BrokerServer":
        self._thread.start()
        return self

    def close(self) -> None:
        self._stopped.set()
        try:
            self._sock.close()
        finally:
            if self._path.exists():
                self._path.unlink()

    def _serve(self) -> None:
        while not self._stopped.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn: socket.socket) -> None:
        with conn:
            creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size)
            _pid, uid, _gid = _PEERCRED.unpack(creds)
            fh = conn.makefile("rwb")
            for line in fh:
                if len(line) > 1_048_576:
                    break
                try:
                    msg = json.loads(line)
                    result = self._broker.handle(msg.get("request"), msg.get("signature"), peer_uid=uid)
                except Exception:
                    result = ResourceResult(CommunicationDecision.BLOCK, ("malformed_request",))
                fh.write(json.dumps(result.to_dict()).encode() + b"\n")
                fh.flush()


def broker_call(socket_path: str | Path, request: Mapping[str, Any], signature: str, *,
                timeout: float = 10.0) -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(socket_path))
        s.sendall(json.dumps({"request": dict(request), "signature": signature}).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


__all__ = [
    "BrokerServer", "ResourceAuditEvent", "ResourcePolicy", "ResourceResult", "ResourceSpec",
    "SharedResourceBroker", "broker_call", "build_request", "request_digest", "sign_request",
    "storage_isolation_problems",
]
