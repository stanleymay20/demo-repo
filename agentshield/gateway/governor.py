"""Framework-agnostic tool-call governor: the core of the MCP gateway, CLI and Python SDK.

Every tool call goes through the same steps:

1. Emergency stop. If the stop file exists, the call is refused before anything else.
2. Tool policy. The capabilities come from the operator's policy file, never from the agent.
   A tool that is not listed is refused.
3. Authorization. A single-use grant is minted, bound to the exact effect (tool, manifest and
   argument digest).
4. Evaluation. The existing AgentShield pipeline evaluates the call, and the signed decision is
   chained to a durable Ed25519 evidence stream before anything runs.
5. Human approval. REVIEW decisions wait for a signed approval made with the review key.
6. Execution. ``enforce_and_execute`` runs in strict-evidence mode (finding N10). The upstream
   call happens only inside the executor, after every check, and its outcome is chained too.

Scope, stated plainly: this governs only the calls routed through it. It does not see, and
cannot stop, actions an agent takes through any other channel (built-in shell or file tools,
direct network access, other MCP servers that are not wrapped).
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Mapping

from ..platform.actions import NORMAL_CAPABILITIES, SENSITIVE_CAPABILITIES, ActionDescriptor
from ..platform.audit import AuditTrail, Ed25519AuditSigner
from ..platform.authorization import AuthorizationScope
from ..platform.detectors import DetectionResult
from ..platform.effects import effect_digest
from ..platform.execution import ExecutionStatus, enforce_and_execute
from ..platform.grants import GrantAuthority
from ..platform.integrity import action_digest, payload_digest, scope_digest, tool_manifest_digest
from ..platform.events import evaluation_digest
from ..platform.keys import EncryptedKeyStore, redact
from ..platform.pipeline import evaluate_request
from ..platform.policy import ContentRisk, Decision
from ..platform.provenance import InputProvenance, TrustLevel
from ..platform.receipts import build_bundle, load_bundle
from ..platform.review import ReviewSigner, ReviewVerifier, load_review_approval
from ..platform.tools import ToolManifest, ToolRegistry

AUDIT_KEY_ID = "gateway-audit"
REVIEW_KEY_ID = "gateway-review"
POLICY_SCHEMA = 1
_KNOWN_CAPABILITIES = NORMAL_CAPABILITIES | SENSITIVE_CAPABILITIES


class GatewayError(Exception):
    pass


class Outcome(str, Enum):
    EXECUTED = "executed"
    BLOCKED = "blocked"
    DENIED_BY_REVIEWER = "denied_by_reviewer"
    REVIEW_TIMEOUT = "review_timeout"
    EMERGENCY_STOP = "emergency_stop"
    UPSTREAM_ERROR = "upstream_error"


@dataclass(frozen=True)
class GovernedResult:
    outcome: Outcome
    reason: str
    request_id: str
    output: Any = None


@dataclass(frozen=True)
class ToolRule:
    name: str
    capabilities: tuple[str, ...]
    version: str = "1"


@dataclass(frozen=True)
class GatewayPolicy:
    tenant: str
    principal: str
    tools: Mapping[str, ToolRule]
    review_timeout_seconds: float = 120.0
    grant_ttl_seconds: float = 300.0
    max_argument_bytes: int = 65536

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "GatewayPolicy":
        allowed = {"schema", "tenant", "principal", "tools", "review_timeout_seconds",
                   "grant_ttl_seconds", "max_argument_bytes"}
        if not isinstance(raw, Mapping) or set(raw) - allowed:
            raise GatewayError(f"policy keys must be a subset of {sorted(allowed)}")
        if raw.get("schema") != POLICY_SCHEMA:
            raise GatewayError("policy schema must be 1")
        tools: dict[str, ToolRule] = {}
        raw_tools = raw.get("tools")
        if not isinstance(raw_tools, Mapping) or not raw_tools:
            raise GatewayError("policy must list at least one tool; unlisted tools are refused")
        for name, rule in raw_tools.items():
            if not isinstance(rule, Mapping) or set(rule) - {"capabilities", "version"}:
                raise GatewayError(f"tool {name!r}: rule keys must be capabilities and optional version")
            caps = rule.get("capabilities")
            if not isinstance(caps, list) or not caps or not all(type(c) is str and c for c in caps):
                raise GatewayError(f"tool {name!r}: capabilities must be a non-empty list of strings")
            tools[name] = ToolRule(name, tuple(caps), str(rule.get("version", "1")))
        review_timeout = float(raw.get("review_timeout_seconds", 120))
        grant_ttl = float(raw.get("grant_ttl_seconds", 300))
        if not 0 < review_timeout < grant_ttl:
            raise GatewayError("review_timeout_seconds must be positive and shorter than grant_ttl_seconds")
        max_bytes = int(raw.get("max_argument_bytes", 65536))
        if max_bytes <= 0:
            raise GatewayError("max_argument_bytes must be positive")
        for field in ("tenant", "principal"):
            if type(raw.get(field)) is not str or not raw[field].strip():
                raise GatewayError(f"{field} must be a non-empty string")
        return cls(raw["tenant"], raw["principal"], tools, review_timeout, grant_ttl, max_bytes)

    @classmethod
    def load(cls, path: Path) -> "GatewayPolicy":
        return cls.from_mapping(json.loads(Path(path).read_text(encoding="utf-8")))

    def unknown_capabilities(self) -> dict[str, list[str]]:
        """Capabilities outside the taxonomy: the engine routes these to human review."""
        return {n: [c for c in r.capabilities if c not in _KNOWN_CAPABILITIES]
                for n, r in self.tools.items() if any(c not in _KNOWN_CAPABILITIES for c in r.capabilities)}


class CredentialPatternDetector:
    """Narrow, deterministic check: flags arguments carrying credential-shaped strings.

    It is not a prompt-injection classifier. It catches obvious exfiltration of keys and
    tokens through tool arguments. HIGH risk blocks sensitive actions and sends normal
    actions to review.
    """

    name = "credential-pattern"
    version = "1"

    def detect(self, content: str) -> DetectionResult:
        hit = redact(content) != content
        return DetectionResult(
            content_risk=ContentRisk.HIGH if hit else ContentRisk.LOW,
            score=1.0 if hit else 0.0, detector_name=self.name, detector_version=self.version,
            rationale="credential-shaped string in tool arguments" if hit else None)


def _private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.lstat()
    if path.is_symlink() or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise GatewayError(f"{path} must be a directory owned by this user with mode 0700")
    return path


def _write_private(path: Path, data: str) -> None:
    tmp = path.with_suffix(path.suffix + f".{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class StateDir:
    """Layout: keys/ (encrypted), evidence/<stream>.jsonl, approvals/{pending,approved,denied}/, STOP."""

    def __init__(self, root: Path) -> None:
        self.root = _private_dir(Path(root))
        self.keys = _private_dir(self.root / "keys")
        self.evidence = _private_dir(self.root / "evidence")
        self.pending = _private_dir(self.root / "approvals" / "pending")
        self.approved = _private_dir(self.root / "approvals" / "approved")
        self.denied = _private_dir(self.root / "approvals" / "denied")
        self.stop_file = self.root / "EMERGENCY_STOP"
        self.public_keys_file = self.root / "public_keys.json"

    # Emergency stop -----------------------------------------------------------------
    def stop(self, reason: str) -> None:
        _write_private(self.stop_file, json.dumps(
            {"reason": reason, "at_utc": datetime.now(timezone.utc).isoformat()}))

    def resume(self) -> bool:
        try:
            self.stop_file.unlink()
            return True
        except FileNotFoundError:
            return False

    def stopped(self) -> str | None:
        try:
            return json.loads(self.stop_file.read_text(encoding="utf-8")).get("reason") or "stopped"
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return "stop file unreadable (fail closed)"

    # Keys ---------------------------------------------------------------------------
    def init_keys(self, passphrase: bytes) -> dict[str, str]:
        store = EncryptedKeyStore(self.keys, passphrase)
        public = {AUDIT_KEY_ID: store.generate(AUDIT_KEY_ID).hex(),
                  REVIEW_KEY_ID: store.generate(REVIEW_KEY_ID).hex()}
        _write_private(self.public_keys_file, json.dumps(public, indent=2))
        return public

    def public_keys(self) -> dict[str, bytes]:
        raw = json.loads(self.public_keys_file.read_text(encoding="utf-8"))
        return {k: bytes.fromhex(v) for k, v in raw.items()}

    def key_store(self, passphrase: bytes) -> EncryptedKeyStore:
        return EncryptedKeyStore(self.keys, passphrase)


class ApprovalQueue:
    """File-backed human approval workflow bound to the engine's ReviewApproval digests."""

    def __init__(self, state: StateDir) -> None:
        self.state = state

    @staticmethod
    def _id_ok(approval_id: str) -> bool:
        return approval_id.startswith("req_") and approval_id[4:].replace("-", "").replace("_", "").isalnum()

    def submit(self, request: Mapping[str, Any]) -> None:
        _write_private(self.state.pending / f"{request['request_id']}.json", json.dumps(request, indent=2))

    def list_pending(self) -> list[dict[str, Any]]:
        items = []
        for path in sorted(self.state.pending.glob("req_*.json")):
            try:
                items.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
        return items

    def _pending(self, request_id: str) -> dict[str, Any]:
        if not self._id_ok(request_id):
            raise GatewayError("malformed request id")
        path = self.state.pending / f"{request_id}.json"
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise GatewayError("no such pending request (expired, decided or never submitted)") from None

    def approve(self, request_id: str, *, reviewer: str, signer: ReviewSigner) -> dict[str, Any]:
        pending = self._pending(request_id)
        expires = datetime.fromisoformat(pending["expires_at_utc"])
        ttl = expires - datetime.now(timezone.utc)
        if ttl <= timedelta(0):
            raise GatewayError("request expired")
        approval = signer.issue(
            request_id=pending["request_id"], action_digest=pending["action_digest"],
            payload_digest=pending["payload_digest"], scope_digest=pending["scope_digest"],
            tool_manifest_digest=pending["tool_manifest_digest"], policy_version=pending["policy_version"],
            evaluation_digest=pending["evaluation_digest"], reviewer=reviewer, ttl=ttl)
        _write_private(self.state.approved / f"{request_id}.json", json.dumps(approval.to_dict(), indent=2))
        (self.state.pending / f"{request_id}.json").unlink(missing_ok=True)
        return approval.to_dict()

    def deny(self, request_id: str, *, reviewer: str, reason: str) -> None:
        self._pending(request_id)
        _write_private(self.state.denied / f"{request_id}.json", json.dumps(
            {"reviewer": reviewer, "reason": reason, "at_utc": datetime.now(timezone.utc).isoformat()}))
        (self.state.pending / f"{request_id}.json").unlink(missing_ok=True)

    def wait(self, request_id: str, timeout: float, *, poll: float = 0.2,
             stopped: Callable[[], str | None] = lambda: None):
        """Return ("approved", ReviewApproval) | ("denied", reason) | ("stopped", reason) | ("timeout", None)."""
        deadline = time.monotonic() + timeout
        approved = self.state.approved / f"{request_id}.json"
        denied = self.state.denied / f"{request_id}.json"
        try:
            while time.monotonic() < deadline:
                halt = stopped()
                if halt:
                    return "stopped", halt
                if denied.exists():
                    return "denied", json.loads(denied.read_text(encoding="utf-8")).get("reason", "")
                if approved.exists():
                    data = json.loads(approved.read_text(encoding="utf-8"))
                    approved.unlink(missing_ok=True)  # single use
                    return "approved", load_review_approval(data)
                time.sleep(poll)
            return "timeout", None
        finally:
            (self.state.pending / f"{request_id}.json").unlink(missing_ok=True)


class _JsonlSink:
    """Synchronous, fsync'd evidence persistence: the record is on disk before the call proceeds."""

    def __init__(self, path: Path) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        self._fh = os.fdopen(fd, "a", encoding="utf-8")
        self._lock = threading.Lock()

    def __call__(self, envelope, event) -> None:
        line = json.dumps({"envelope": envelope.to_dict(), "event": event.to_dict()},
                          sort_keys=True, ensure_ascii=False, allow_nan=False)
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()
            os.fsync(self._fh.fileno())


def export_stream(state: StateDir, stream_id: str) -> str:
    """Build a v1 evidence bundle (JSON) from a persisted stream, including used approvals."""
    from ..platform.receipts import BUNDLE_SCHEMA_VERSION, RECEIPT_PROFILE, _record_type

    path = state.evidence / f"{stream_id}.jsonl"
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        records.append({"record_type": _record_type(item["event"]), "event": item["event"],
                        "envelope": item["envelope"]})
    approvals = []
    used = state.evidence / f"{stream_id}.approvals.jsonl"
    if used.exists():
        approvals = [json.loads(l) for l in used.read_text(encoding="utf-8").splitlines() if l.strip()]
    bundle = load_bundle({
        "schema_version": BUNDLE_SCHEMA_VERSION, "receipt_profile": RECEIPT_PROFILE,
        "exported_at_utc": datetime.now(timezone.utc).isoformat(), "records": records,
        "review_approvals": approvals})
    return bundle.to_json()


class Governor:
    """Govern tool calls for one stream (one gateway session)."""

    def __init__(self, policy: GatewayPolicy, state: StateDir, *, passphrase: bytes,
                 stream_id: str | None = None, clock: Callable[[], datetime] | None = None) -> None:
        self.policy = policy
        self.state = state
        self.approvals = ApprovalQueue(state)
        store = state.key_store(passphrase)
        audit_raw = store.load(AUDIT_KEY_ID).reveal()
        self._signer = Ed25519AuditSigner({AUDIT_KEY_ID: audit_raw}, active_key_id=AUDIT_KEY_ID)
        public = state.public_keys()
        if self._signer.public_keys()[AUDIT_KEY_ID] != public[AUDIT_KEY_ID]:
            raise GatewayError("audit key does not match public_keys.json")
        self._review_verifier = ReviewVerifier({REVIEW_KEY_ID: public[REVIEW_KEY_ID]})
        self.stream_id = stream_id or ("session-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                                       + "-" + secrets.token_hex(4))
        evidence_path = state.evidence / f"{self.stream_id}.jsonl"
        if evidence_path.exists():
            raise GatewayError("evidence stream already exists; streams are never reopened or rewritten")
        self.trail = AuditTrail(self._signer, sink=_JsonlSink(evidence_path))
        self._used_approvals = state.evidence / f"{self.stream_id}.approvals.jsonl"
        self.authority = GrantAuthority()
        self.registry = ToolRegistry(tuple(ToolManifest(r.name, r.capabilities, r.version)
                                           for r in policy.tools.values()))
        self.detector = CredentialPatternDetector()

    def visible_tools(self, upstream_names: list[str]) -> list[str]:
        return [n for n in upstream_names if n in self.policy.tools]

    def call(self, tool_name: str, arguments: Mapping[str, Any],
             upstream: Callable[[str, Mapping[str, Any]], Any]) -> GovernedResult:
        request_id = "req_" + secrets.token_urlsafe(12)
        halt = self.state.stopped()
        if halt:
            return GovernedResult(Outcome.EMERGENCY_STOP, f"emergency stop active: {halt}", request_id)
        try:
            content = json.dumps(arguments, sort_keys=True, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError):
            return GovernedResult(Outcome.BLOCKED, "arguments are not plain JSON", request_id)
        if len(content.encode("utf-8")) > self.policy.max_argument_bytes:
            return GovernedResult(Outcome.BLOCKED, "arguments exceed max_argument_bytes", request_id)

        rule = self.policy.tools.get(tool_name)
        # Unlisted tools are evaluated against an empty-capability descriptor so the refusal is
        # recorded as signed evidence (tool unregistered -> BLOCK) rather than silently dropped.
        action = ActionDescriptor(tool_name, rule.capabilities if rule else ("unlisted_tool",))
        manifest = ToolManifest(tool_name, action.capabilities, rule.version if rule else "1")
        payload = {"tool": tool_name, "arguments": json.loads(content)}
        scope = AuthorizationScope(
            "grant_" + secrets.token_urlsafe(12), action.capabilities, issuer="agentshield-gateway",
            principal=self.policy.principal, tenant=self.policy.tenant,
            allowed_effects=(effect_digest(action=action, payload=payload, manifest=manifest),))
        self.authority.issue(scope, ttl=timedelta(seconds=self.policy.grant_ttl_seconds))
        if True:  # evaluation chains the signed decision before returning
            pipeline = evaluate_request(
                request_id=request_id, source_type="mcp_tool_call", content=content, action=action,
                payload=payload, detector=self.detector,
                provenance=InputProvenance("mcp_tool_call", source_id=tool_name,
                                           trust_level=TrustLevel.UNTRUSTED, content_type="application/json"),
                authorization_scope=scope, tool_registry=self.registry, grant_authority=self.authority,
                audit_trail=self.trail)

        approval = None
        if pipeline.policy.decision is Decision.REVIEW:
            event = pipeline.audit_event
            expires = datetime.now(timezone.utc) + timedelta(seconds=self.policy.review_timeout_seconds)
            self.approvals.submit({
                "request_id": request_id, "stream_id": self.stream_id, "tool": tool_name,
                "arguments_preview": redact(content)[:2000], "reason": pipeline.policy.reason,
                "capabilities": list(action.capabilities), "expires_at_utc": expires.isoformat(),
                "action_digest": action_digest(action), "payload_digest": payload_digest(payload),
                "scope_digest": scope_digest(scope), "tool_manifest_digest": tool_manifest_digest(manifest),
                "policy_version": pipeline.policy.policy_version, "evaluation_digest": evaluation_digest(event)})
            status, value = self.approvals.wait(request_id, self.policy.review_timeout_seconds,
                                                stopped=self.state.stopped)
            if status == "denied":
                return GovernedResult(Outcome.DENIED_BY_REVIEWER, f"reviewer denied: {value}", request_id)
            if status == "stopped":
                return GovernedResult(Outcome.EMERGENCY_STOP, f"emergency stop active: {value}", request_id)
            if status == "timeout":
                return GovernedResult(Outcome.REVIEW_TIMEOUT, "no human decision before the timeout", request_id)
            approval = value

        if self.state.stopped():  # re-check immediately before dispatch
            return GovernedResult(Outcome.EMERGENCY_STOP, "emergency stop active", request_id)

        upstream_error: list[str] = []

        class _Executor:
            def execute(self, *, action_name, payload):
                try:
                    return upstream(action_name, payload["arguments"])
                except Exception as exc:  # recorded as a failed execution, then reported
                    upstream_error.append(type(exc).__name__)
                    raise

        if True:
            result = enforce_and_execute(
                pipeline_result=pipeline, action=action, payload=payload, executor=_Executor(),
                authorization_scope=scope, tool_registry=self.registry, grant_authority=self.authority,
                review_approval=approval, review_verifier=self._review_verifier if approval else None,
                audit_trail=self.trail, strict_evidence=True)
        if approval is not None and result.status is ExecutionStatus.EXECUTED:
            with open(self._used_approvals, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(approval.to_dict(), sort_keys=True) + "\n")
        if result.status is ExecutionStatus.EXECUTED:
            return GovernedResult(Outcome.EXECUTED, result.reason, request_id, result.output)
        if upstream_error:
            return GovernedResult(Outcome.UPSTREAM_ERROR, f"upstream tool failed ({upstream_error[0]})", request_id)
        if rule is None:
            return GovernedResult(Outcome.BLOCKED, "tool is not in the gateway policy (refused and recorded)",
                                  request_id)
        return GovernedResult(Outcome.BLOCKED, result.reason, request_id)
