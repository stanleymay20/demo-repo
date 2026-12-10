"""Regressions for audit findings N9 (tenant isolation), N10 (mandatory evidence),
N11 (offline anchor verification), N12 (bounded database waits) and N15 (key lifecycle)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
import logging
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

from agentshield.platform.actions import ActionDescriptor
from agentshield.platform.anchors import (
    AnchorPublication,
    anchor_receipt_to_dict,
    anchor_statement_digest,
    publish_verified_head_anchor,
    verify_anchor_receipt,
)
from agentshield.platform.audit import AuditSigner, AuditTrail, AuditVerificationStatus, Ed25519AuditSigner, verify_chain
from agentshield.platform.authorization import AuthorizationScope
from agentshield.platform.detectors import DetectionResult
from agentshield.platform.effects import effect_digest
from agentshield.platform.execution import ExecutionStatus, enforce_and_execute
from agentshield.platform.grants import GrantAuthority
from agentshield.platform.keys import (
    EncryptedKeyStore,
    KeyRole,
    KeyStoreError,
    Keyring,
    KeyringAuditVerifier,
    PrivateKeyMaterial,
    PublicKeyRecord,
    RedactingFilter,
    redact,
)
from agentshield.platform.pipeline import evaluate_request
from agentshield.platform.policy import ContentRisk
from agentshield.platform.provenance import InputProvenance, TrustLevel
from agentshield.platform.receipts import build_bundle
from agentshield.platform.tenancy import (
    TenantBoundAuditTrail,
    TenantIsolationError,
    TenantStreams,
    export_tenant_bundle,
    verify_tenant_bundle,
)
from agentshield.platform.tools import ToolManifest, ToolRegistry

DSN = os.getenv("AGENTSHIELD_TEST_POSTGRES_DSN")


class _Low:
    def detect(self, _content):
        return DetectionResult(ContentRisk.LOW, 0.01, "findings-test", "1")


class _Exec:
    def __init__(self):
        self.calls = 0

    def execute(self, *, action_name, payload):
        self.calls += 1
        return {"ok": True}


def governed(trail, *, tenant, request_id, evaluate_trail=None, strict=None, executor=None):
    """A genuine evaluate -> execute flow for one tenant."""
    action = ActionDescriptor("docs.read", ("read_data",))
    payload = {"doc": request_id}
    manifest = ToolManifest(action.name, action.capabilities, "1")
    scope = AuthorizationScope(
        f"grant-{request_id}", action.capabilities, issuer="policy-service", principal="user-1",
        tenant=tenant, allowed_effects=(effect_digest(action=action, payload=payload, manifest=manifest),))
    authority = GrantAuthority()
    authority.issue(scope)
    registry = ToolRegistry((manifest,))
    pipeline = evaluate_request(
        request_id=request_id, source_type="user_input", content="read it", action=action, payload=payload,
        detector=_Low(), provenance=InputProvenance("user_input", trust_level=TrustLevel.TRUSTED),
        authorization_scope=scope, tool_registry=registry, grant_authority=authority,
        audit_trail=evaluate_trail if evaluate_trail is not None else trail)
    return enforce_and_execute(
        pipeline_result=pipeline, action=action, payload=payload, executor=executor or _Exec(),
        authorization_scope=scope, tool_registry=registry, grant_authority=authority, audit_trail=trail,
        strict_evidence=strict)


class TenantIsolationTests(unittest.TestCase):  # N9
    def setUp(self):
        self.signer = Ed25519AuditSigner({"audit": b"t" * 32}, active_key_id="audit")
        self.keys = self.signer.public_keys()
        self.streams = TenantStreams(lambda tenant: AuditTrail(self.signer))

    def test_each_tenant_gets_its_own_chain_and_exports_only_its_records(self):
        a, b = self.streams.trail_for("tenant-a"), self.streams.trail_for("tenant-b")
        self.assertIs(governed(a, tenant="tenant-a", request_id="ra").status, ExecutionStatus.EXECUTED)
        self.assertIs(governed(b, tenant="tenant-b", request_id="rb").status, ExecutionStatus.EXECUTED)
        bundle = export_tenant_bundle(a, requester_tenant="tenant-a")
        text = bundle.to_json()
        self.assertNotIn("tenant-b", text)
        self.assertNotIn("\"rb\"", text)
        self.assertTrue(verify_tenant_bundle(bundle, self.keys, expected_tenant="tenant-a").valid)
        self.assertFalse(verify_tenant_bundle(bundle, self.keys, expected_tenant="tenant-b").valid)

    def test_cross_tenant_writes_and_exports_are_refused(self):
        a = self.streams.trail_for("tenant-a")
        # Tenant B's decision may not be written into tenant A's stream: the governed
        # flow then fails closed because its decision could not be recorded.
        with self.assertRaises(TenantIsolationError):
            governed(a, tenant="tenant-b", request_id="x")
        with self.assertRaises(TenantIsolationError):
            a.append({"event_schema_version": "agentshield-execution-audit-event-v2", "request_id": "never-admitted"})
        with self.assertRaises(TenantIsolationError):
            a.append({"event_schema_version": "custom", "note": "anything"})
        governed(a, tenant="tenant-a", request_id="ok")
        with self.assertRaises(TenantIsolationError):
            export_tenant_bundle(a, requester_tenant="tenant-b")

    def test_mixed_tenant_bundle_fails_tenant_verification(self):
        shared = AuditTrail(self.signer)  # the old, unsafe single stream
        governed(shared, tenant="tenant-a", request_id="ra")
        governed(shared, tenant="tenant-b", request_id="rb")
        bundle = build_bundle(shared.envelopes, shared.events)
        result = verify_tenant_bundle(bundle, self.keys, expected_tenant="tenant-a")
        self.assertFalse(result.valid)
        self.assertEqual(result.first_invalid_index, 3)

    def test_decisions_without_a_committed_tenant_are_refused(self):
        a = self.streams.trail_for("tenant-a")
        with self.assertRaises(TenantIsolationError):
            a.append({"event_schema_version": "agentshield-audit-event-v1", "request_id": "r", "metadata": {}})


class StrictEvidenceTests(unittest.TestCase):  # N10
    def setUp(self):
        self.trail = AuditTrail(Ed25519AuditSigner({"audit": b"s" * 32}, active_key_id="audit"))

    def test_strict_mode_requires_explicit_durable_signed_trail(self):
        executor = _Exec()
        result = governed(None, tenant="t", request_id="r1", evaluate_trail=self.trail, strict=True, executor=executor)
        self.assertIs(result.status, ExecutionStatus.BLOCKED)
        self.assertIn("explicit audit trail", result.reason)
        self.assertEqual(executor.calls, 0)

    def test_strict_mode_refuses_hmac_trail(self):
        hmac_trail = AuditTrail(AuditSigner({"k": b"h" * 32}, active_key_id="k"))
        result = governed(hmac_trail, tenant="t", request_id="r2", strict=True)
        self.assertIs(result.status, ExecutionStatus.BLOCKED)
        self.assertIn("Ed25519", result.reason)

    def test_strict_mode_requires_the_decision_in_the_same_trail(self):
        other = AuditTrail(Ed25519AuditSigner({"audit": b"o" * 32}, active_key_id="audit"))
        result = governed(self.trail, tenant="t", request_id="r3", evaluate_trail=other, strict=True)
        self.assertIs(result.status, ExecutionStatus.BLOCKED)
        self.assertIn("decision", result.reason)

    def test_strict_mode_allows_fully_evidenced_execution_and_env_flag_enables_it(self):
        self.assertIs(governed(self.trail, tenant="t", request_id="r4", strict=True).status, ExecutionStatus.EXECUTED)
        os.environ["AGENTSHIELD_STRICT_EVIDENCE"] = "1"
        try:
            result = governed(None, tenant="t", request_id="r5", evaluate_trail=self.trail)
        finally:
            del os.environ["AGENTSHIELD_STRICT_EVIDENCE"]
        self.assertIs(result.status, ExecutionStatus.BLOCKED)

    def test_default_mode_is_unchanged_for_compatibility(self):
        self.assertIs(governed(None, tenant="t", request_id="r6", evaluate_trail=self.trail).status,
                      ExecutionStatus.EXECUTED)


class _Publisher:
    def __init__(self, lie=False):
        self.lie = lie
        self.published = []

    def publish(self, statement):
        self.published.append(statement)
        digest = "0" * 64 if self.lie else anchor_statement_digest(statement)
        return AnchorPublication(f"log://entry/{len(self.published)}", digest)


class AnchorVerificationTests(unittest.TestCase):  # N11
    def setUp(self):
        self.signer = Ed25519AuditSigner({"audit": b"a" * 32}, active_key_id="audit")
        self.keys = self.signer.public_keys()
        self.trail = AuditTrail(self.signer)
        governed(self.trail, tenant="t", request_id="anchor-1")
        self.receipt = publish_verified_head_anchor(
            stream_id="tenant:t", envelopes=self.trail.envelopes, events=self.trail.events,
            public_keys=self.keys, publisher=_Publisher())
        self.bundle = build_bundle(self.trail.envelopes, self.trail.events)

    def test_receipt_verifies_offline_against_bundle(self):
        ok, reason = verify_anchor_receipt(json.dumps(anchor_receipt_to_dict(self.receipt)), self.bundle.to_json(),
                                           self.keys, expected_stream_id="tenant:t")
        self.assertTrue(ok, reason)

    def test_tampered_receipt_or_wrong_stream_or_key_fails(self):
        d = anchor_receipt_to_dict(self.receipt)
        d["statement"]["sequence"] = 0
        self.assertEqual(verify_anchor_receipt(d, self.bundle, self.keys)[1], "statement digest does not match the statement")
        self.assertFalse(verify_anchor_receipt(self.receipt, self.bundle, self.keys, expected_stream_id="tenant:x")[0])
        other = Ed25519AuditSigner({"audit": b"z" * 32}, active_key_id="audit").public_keys()
        self.assertIn("does not verify", verify_anchor_receipt(self.receipt, self.bundle, other)[1])

    def test_receipt_for_a_different_chain_fails(self):
        trail2 = AuditTrail(self.signer)
        governed(trail2, tenant="t", request_id="anchor-2")
        governed(trail2, tenant="t", request_id="anchor-3")
        ok, reason = verify_anchor_receipt(self.receipt, build_bundle(trail2.envelopes, trail2.events), self.keys)
        self.assertFalse(ok)
        self.assertIn("head hash", reason)

    def test_refuses_to_anchor_forged_chain_or_lying_provider(self):
        forged = list(self.trail.events)
        forged[0] = dict(forged[0].to_dict(), decision="block")
        with self.assertRaises(ValueError):
            publish_verified_head_anchor(stream_id="s", envelopes=self.trail.envelopes, events=forged,
                                         public_keys=self.keys, publisher=_Publisher())
        with self.assertRaises(RuntimeError):
            publish_verified_head_anchor(stream_id="s", envelopes=self.trail.envelopes, events=self.trail.events,
                                         public_keys=self.keys, publisher=_Publisher(lie=True))


T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


class KeyLifecycleTests(unittest.TestCase):  # N15
    def _event(self, at):
        return {"event_schema_version": "custom-v1", "timestamp_utc": at.isoformat(), "n": at.minute}

    def test_rotation_retirement_and_compromise_cut_over(self):
        old = Ed25519AuditSigner({"audit-1": b"1" * 32}, active_key_id="audit-1")
        new = Ed25519AuditSigner({"audit-2": b"2" * 32}, active_key_id="audit-2")
        ring = Keyring([PublicKeyRecord("audit-1", KeyRole.AUDIT, old.public_keys()["audit-1"], T0, T0 + timedelta(days=365))])
        trail = AuditTrail(old)
        for m in range(3):
            trail.append(self._event(T0 + timedelta(minutes=m)))
        ring.rotate("audit-1", PublicKeyRecord("audit-2", KeyRole.AUDIT, new.public_keys()["audit-2"], T0,
                                               T0 + timedelta(days=365)), at=T0 + timedelta(minutes=10))
        self.assertTrue(verify_chain(KeyringAuditVerifier(ring, stream_id="s"), trail.envelopes, trail.events).valid)
        # A record signed by the retired key but dated after retirement is not accepted.
        trail.append(self._event(T0 + timedelta(minutes=11)))
        r = verify_chain(KeyringAuditVerifier(ring, stream_id="s"), trail.envelopes, trail.events)
        self.assertIs(r.status, AuditVerificationStatus.KEY_NOT_VALID)
        self.assertEqual(r.first_invalid_index, 3)
        # Compromise: only records up to the anchored sequence survive, whatever their dates.
        ring.revoke_compromised("audit-1", at=T0 + timedelta(minutes=5), accepted_through_sequence={"s": 1})
        r = verify_chain(KeyringAuditVerifier(ring, stream_id="s"), trail.envelopes, trail.events)
        self.assertEqual((r.status, r.first_invalid_index), (AuditVerificationStatus.KEY_NOT_VALID, 2))

    def test_role_separation_and_wrong_role_rejected(self):
        signer = Ed25519AuditSigner({"k": b"3" * 32}, active_key_id="k")
        pub = signer.public_keys()["k"]
        ring = Keyring([PublicKeyRecord("rev", KeyRole.REVIEW, pub, T0, T0 + timedelta(days=1))])
        with self.assertRaises(ValueError):
            ring.add(PublicKeyRecord("audit", KeyRole.AUDIT, pub, T0, T0 + timedelta(days=1)))
        with self.assertRaises(ValueError):
            KeyringAuditVerifier(ring)  # no audit keys at all

    def test_keyring_round_trip(self):
        signer = Ed25519AuditSigner({"k": b"4" * 32}, active_key_id="k")
        ring = Keyring([PublicKeyRecord("k", KeyRole.AUDIT, signer.public_keys()["k"], T0, T0 + timedelta(days=1))])
        ring.revoke_compromised("k", at=T0 + timedelta(hours=1), accepted_through_sequence={"s": 7})
        again = Keyring.from_json(ring.to_json())
        self.assertEqual(again.get("k").to_dict(), ring.get("k").to_dict())

    def test_encrypted_store_permissions_encryption_and_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            store = EncryptedKeyStore(Path(d) / "keys", b"correct horse battery staple")
            pub = store.generate("audit-x")
            pem = (Path(d) / "keys" / "audit-x.pem").read_bytes()
            self.assertIn(b"ENCRYPTED PRIVATE KEY", pem)
            material = store.load("audit-x")
            self.assertEqual(len(material.reveal()), 32)
            self.assertNotIn(material.reveal().hex(), repr(material) + str(material) + f"{material}")
            self.assertNotIn("staple", repr(store))
            signer = Ed25519AuditSigner({"audit-x": material.reveal()}, active_key_id="audit-x")
            self.assertEqual(signer.public_keys()["audit-x"], pub)
            with self.assertRaises(KeyStoreError):
                EncryptedKeyStore(Path(d) / "keys", b"wrong passphrase value!!").load("audit-x")
            os.chmod(Path(d) / "keys" / "audit-x.pem", 0o644)
            with self.assertRaises(KeyStoreError):
                store.load("audit-x")
            os.chmod(Path(d) / "keys" / "audit-x.pem", 0o600)
            store.destroy("audit-x")
            self.assertFalse((Path(d) / "keys" / "audit-x.pem").exists())
            with self.assertRaises(TypeError):
                import pickle
                pickle.dumps(material)

    def test_logs_are_redacted(self):
        stream = io.StringIO()
        logger = logging.getLogger("agentshield.redaction-test")
        handler = logging.StreamHandler(stream)
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)
        logger.propagate = False
        try:
            logger.warning("connecting to %s with token %s", "postgresql://svc:hunter2@db/agentshield",
                           "ghp_" + "a" * 36)
            logger.warning("password=SuperSecret1 and AKIAABCDEFGHIJKLMNOP")
        finally:
            logger.removeHandler(handler)
        out = stream.getvalue()
        for secret in ("hunter2", "ghp_aaaa", "SuperSecret1", "AKIAABCDEFGHIJKLMNOP"):
            self.assertNotIn(secret, out)
        self.assertIn("postgresql://svc:<redacted>@db", out)
        self.assertEqual(redact("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"), "<redacted-private-key>")


@unittest.skipUnless(DSN, "AGENTSHIELD_TEST_POSTGRES_DSN is not configured")
class BoundedDatabaseWaitTests(unittest.TestCase):  # N12
    def test_audit_append_times_out_instead_of_hanging_behind_a_stuck_lock(self):
        import psycopg
        from agentshield.platform.postgres_audit import PostgresAuditTrail

        signer = Ed25519AuditSigner({"audit": b"p" * 32}, active_key_id="audit")
        factory = lambda: psycopg.connect(DSN, autocommit=False)  # noqa: E731
        trail = PostgresAuditTrail(factory, signer, stream_id="n12-stream", table_name="n12_audit",
                                   lock_timeout_ms=500, statement_timeout_ms=2000)
        trail.ensure_schema()
        trail.append({"event_schema_version": "custom-v1", "n": 1})
        blocker = factory()
        cur = blocker.cursor()
        cur.execute("LOCK TABLE n12_audit IN ACCESS EXCLUSIVE MODE")
        try:
            start = time.monotonic()
            with self.assertRaises(Exception):
                trail.append({"event_schema_version": "custom-v1", "n": 2})
            self.assertLess(time.monotonic() - start, 3.0)
        finally:
            blocker.rollback()
            blocker.close()
        trail.append({"event_schema_version": "custom-v1", "n": 3})  # recovers after the lock is released
        self.assertEqual([e["n"] for e in trail.events], [1, 3])

    def test_grant_consume_times_out_and_grant_stays_unconsumed(self):
        import psycopg
        from agentshield.platform.grants import GrantStatus
        from agentshield.platform.postgres_grants import PostgresGrantAuthority

        factory = lambda: psycopg.connect(DSN, autocommit=False)  # noqa: E731
        authority = PostgresGrantAuthority(factory, table_name="n12_grants", lock_timeout_ms=500)
        authority.ensure_schema()
        scope = AuthorizationScope("n12-grant-" + str(time.time_ns()), ("read_data",), issuer="svc")
        authority.issue(scope)
        blocker = factory()
        cur = blocker.cursor()
        cur.execute("SELECT 1 FROM n12_grants WHERE grant_id = %s FOR UPDATE", (scope.grant_id,))
        try:
            start = time.monotonic()
            with self.assertRaises(Exception):
                authority.consume(scope)
            self.assertLess(time.monotonic() - start, 3.0)
        finally:
            blocker.rollback()
            blocker.close()
        status, _ = authority.consume(scope)
        self.assertIs(status, GrantStatus.VALID)

    def test_invalid_timeout_configuration_rejected(self):
        from agentshield.platform.postgres_grants import PostgresGrantAuthority
        with self.assertRaises(ValueError):
            PostgresGrantAuthority(lambda: None, lock_timeout_ms=0)


if __name__ == "__main__":
    unittest.main()


class StandaloneVerifierTenantAnchorTests(unittest.TestCase):
    """The dependency-light CLI enforces the same tenant and anchor rules."""

    def test_cli_tenant_and_anchor_checks(self):
        import subprocess
        import sys
        signer = Ed25519AuditSigner({"audit": b"c" * 32}, active_key_id="audit")
        key_hex = signer.public_keys()["audit"].hex()
        trail = AuditTrail(signer)
        governed(trail, tenant="tenant-a", request_id="cli-1")
        receipt = publish_verified_head_anchor(stream_id="tenant:tenant-a", envelopes=trail.envelopes,
                                               events=trail.events, public_keys=signer.public_keys(),
                                               publisher=_Publisher())
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as d:
            b = Path(d) / "bundle.json"
            a = Path(d) / "anchor.json"
            b.write_text(build_bundle(trail.envelopes, trail.events).to_json())
            a.write_text(json.dumps(anchor_receipt_to_dict(receipt)))

            def run(*extra):
                return subprocess.run([sys.executable, str(root / "tools" / "agentshield_verify.py"), str(b),
                                       "--pubkey", f"audit={key_hex}", *extra], capture_output=True, text=True)
            self.assertEqual(run("--expected-tenant", "tenant-a", "--anchor", str(a),
                                 "--expected-stream", "tenant:tenant-a").returncode, 0)
            self.assertEqual(run("--expected-tenant", "tenant-b").returncode, 1)
            self.assertEqual(run("--anchor", str(a), "--expected-stream", "tenant:other").returncode, 1)
            bad = json.loads(a.read_text())
            bad["statement"]["sequence"] = 0
            a.write_text(json.dumps(bad))
            self.assertEqual(run("--anchor", str(a)).returncode, 1)
