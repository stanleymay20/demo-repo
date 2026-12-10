"""Tenant-isolated evidence (finding N9).

Problem: a v1 receipt must be verified from sequence 0, so if several tenants share one
audit stream, a receipt for one action carries every earlier record of every tenant.

Fix (structural, not by filtering): one evidence stream per tenant.

* ``TenantBoundAuditTrail`` wraps a trail that belongs to exactly one tenant and refuses
  any record that does not provably belong to it: policy decisions must carry a committed
  authorization scope whose tenant equals the stream's tenant; execution records must refer
  to a request already admitted by such a decision in the same stream; nothing else may be
  written.
* ``TenantStreams`` hands out the bound trail for a tenant (creating it from a factory, for
  example a ``PostgresAuditTrail`` with ``stream_id=f"tenant:{tenant}"``).
* ``export_tenant_bundle`` refuses cross-tenant export requests, and
  ``verify_tenant_bundle`` fails any bundle containing a record not bound to the expected
  tenant, so a verifier is never shown another tenant's data as valid evidence.

Signed checkpoints with Merkle inclusion proofs (receipts v2) would further shrink each
receipt to the records it needs; that is future work and not required for isolation.
"""

from __future__ import annotations

import re
from threading import RLock
from typing import Any, Callable, Mapping, Sequence

from .audit import AuditEnvelope, ChainVerificationResult, AuditVerificationStatus
from .receipts import (
    EvidenceBundle,
    _event_mapping,
    _record_type,
    _scope_evidence_valid,
    build_bundle,
    load_bundle,
    verify_bundle,
)

_TENANT = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")


class TenantIsolationError(PermissionError):
    pass


def _check_tenant(tenant: Any) -> str:
    if type(tenant) is not str or not _TENANT.match(tenant):
        raise TenantIsolationError("tenant must be a non-empty identifier")
    return tenant


def record_tenant(event: Mapping[str, Any]) -> str | None:
    """Tenant proven by a policy decision's committed scope, else None."""

    if _record_type(event) != "policy_decision" or not _scope_evidence_valid(event):
        return None
    metadata = event.get("metadata")
    if type(metadata) is not dict or metadata.get("authorization_scope_digest") is None:
        return None
    tenant = metadata.get("authorization_tenant")
    return tenant if type(tenant) is str and tenant else None


class TenantBoundAuditTrail:
    """An audit trail that only accepts records provably belonging to one tenant."""

    def __init__(self, inner: Any, tenant: str) -> None:
        if not hasattr(inner, "append"):
            raise TypeError("inner trail must expose append()")
        self._inner = inner
        self.tenant = _check_tenant(tenant)
        self._admitted_requests: set[str] = set()
        self._lock = RLock()
        for event in getattr(inner, "events", ()):  # rebuild state for durable trails
            mapped = _event_mapping(event)
            if record_tenant(mapped) == self.tenant:
                self._admitted_requests.add(mapped["request_id"])

    def append(self, event: Any) -> AuditEnvelope:
        mapped = _event_mapping(event)
        kind = _record_type(mapped)
        with self._lock:
            if kind == "policy_decision":
                tenant = record_tenant(mapped)
                if tenant != self.tenant:
                    raise TenantIsolationError("decision is not bound to this stream's tenant")
                envelope = self._inner.append(event)
                self._admitted_requests.add(mapped["request_id"])
                return envelope
            if kind == "execution_lifecycle":
                if mapped.get("request_id") not in self._admitted_requests:
                    raise TenantIsolationError("execution record has no admitted decision in this tenant stream")
                return self._inner.append(event)
            raise TenantIsolationError("record type is not permitted in a tenant evidence stream")

    @property
    def envelopes(self) -> tuple[AuditEnvelope, ...]:
        return tuple(self._inner.envelopes)

    @property
    def events(self) -> tuple[Any, ...]:
        return tuple(self._inner.events)

    @property
    def head(self) -> AuditEnvelope | None:
        return self._inner.head


class TenantStreams:
    """One evidence stream per tenant, created on first use from ``factory(tenant)``."""

    def __init__(self, factory: Callable[[str], Any]) -> None:
        self._factory = factory
        self._streams: dict[str, TenantBoundAuditTrail] = {}
        self._lock = RLock()

    def trail_for(self, tenant: str) -> TenantBoundAuditTrail:
        tenant = _check_tenant(tenant)
        with self._lock:
            if tenant not in self._streams:
                self._streams[tenant] = TenantBoundAuditTrail(self._factory(tenant), tenant)
            return self._streams[tenant]


def export_tenant_bundle(trail: TenantBoundAuditTrail, *, requester_tenant: str,
                         review_approvals: Sequence[Any] = (), **kwargs) -> EvidenceBundle:
    """Export a tenant's evidence. The caller's authenticated tenant must match the stream."""

    if type(trail) is not TenantBoundAuditTrail:
        raise TypeError("export requires a TenantBoundAuditTrail")
    if _check_tenant(requester_tenant) != trail.tenant:
        raise TenantIsolationError("cross-tenant evidence export refused")
    return build_bundle(trail.envelopes, trail.events, review_approvals=review_approvals, **kwargs)


def verify_tenant_bundle(bundle: EvidenceBundle | str | bytes | Mapping[str, Any],
                         public_keys: Mapping[str, bytes], *, expected_tenant: str,
                         review_public_keys: Mapping[str, bytes] | None = None) -> ChainVerificationResult:
    """Verify a bundle AND that every record belongs to ``expected_tenant``."""

    expected_tenant = _check_tenant(expected_tenant)
    parsed = bundle if isinstance(bundle, EvidenceBundle) else load_bundle(bundle)
    result = verify_bundle(parsed, public_keys, review_public_keys=review_public_keys)
    if not result.valid:
        return result
    admitted: set[str] = set()
    for index, record in enumerate(parsed.records):
        kind = _record_type(record.event)
        if kind == "policy_decision" and record_tenant(record.event) == expected_tenant:
            admitted.add(record.event["request_id"])
            continue
        if kind == "execution_lifecycle" and record.event.get("request_id") in admitted:
            continue
        return ChainVerificationResult(AuditVerificationStatus.EVENT_MISMATCH, verified_count=index,
                                       first_invalid_index=index)
    return result


__all__ = ["TenantBoundAuditTrail", "TenantIsolationError", "TenantStreams", "export_tenant_bundle",
           "record_tenant", "verify_tenant_bundle"]
