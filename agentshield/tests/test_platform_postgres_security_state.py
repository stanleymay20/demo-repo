"""Distributed security state: atomic nonce consumption, shared rate limits, durable stop and
revocation, and fail-closed behaviour when the database is unavailable."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
import unittest
import uuid

from agentshield.platform.security_state import (
    InMemorySecurityState,
    PostgresSecurityState,
    SecurityStateUnavailable,
)

DSN = os.getenv("AGENTSHIELD_TEST_POSTGRES_DSN")
T0 = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)


class InMemorySecurityStateTests(unittest.TestCase):
    def test_single_use_and_expiry(self):
        s = InMemorySecurityState()
        self.assertTrue(s.consume("n", "k", T0 + timedelta(seconds=5), T0))
        self.assertFalse(s.consume("n", "k", T0 + timedelta(seconds=5), T0))
        self.assertTrue(s.consume("n", "k", T0 + timedelta(seconds=20), T0 + timedelta(seconds=6)))

    def test_capacity_exhaustion_fails_closed(self):
        s = InMemorySecurityState(capacity=1)
        s.consume("n", "a", T0 + timedelta(minutes=1), T0)
        with self.assertRaises(SecurityStateUnavailable):
            s.consume("n", "b", T0 + timedelta(minutes=1), T0)


@unittest.skipUnless(DSN, "AGENTSHIELD_TEST_POSTGRES_DSN is not configured")
class PostgresSecurityStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg

        cls.psycopg = psycopg
        cls.prefix = "t_" + uuid.uuid4().hex[:10]
        cls.state = cls.make()
        cls.state.ensure_schema()

    @classmethod
    def make(cls):
        return PostgresSecurityState(lambda: cls.psycopg.connect(DSN, autocommit=False), prefix=cls.prefix)

    def test_exactly_one_of_32_concurrent_consumers_wins(self):
        key = uuid.uuid4().hex
        workers = [self.make() for _ in range(32)]
        with ThreadPoolExecutor(max_workers=32) as pool:
            results = list(pool.map(lambda s: s.consume("acf:id:x", key, T0 + timedelta(minutes=5), T0), workers))
        self.assertEqual(results.count(True), 1)

    def test_rate_limit_is_shared_across_workers_under_concurrency(self):
        principal = "agent-" + uuid.uuid4().hex[:6]
        workers = [self.make() for _ in range(40)]
        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(lambda s: s.admit_rate(principal, 10, 60, T0), workers))
        self.assertEqual(results.count(True), 10)
        self.assertTrue(self.make().admit_rate(principal, 10, 60, T0 + timedelta(seconds=61)))

    def test_stop_and_revocation_are_visible_to_other_workers(self):
        a, b = self.make(), self.make()
        a.set_emergency_stop("duty-officer", "incident")
        self.assertEqual(b.emergency_stop(), ("duty-officer", "incident"))
        a.clear_emergency_stop("duty-officer", "resolved")
        self.assertIsNone(b.emergency_stop())
        principal = "agent-" + uuid.uuid4().hex[:6]
        a.revoke(principal, "soc", "leak")
        self.assertTrue(b.is_revoked(principal))

    def test_database_failure_raises_so_callers_deny(self):
        def broken():
            raise self.psycopg.OperationalError("connection refused")
        s = PostgresSecurityState(broken, prefix=self.prefix)
        for call in (lambda: s.consume("n", "k", T0 + timedelta(minutes=1), T0),
                     lambda: s.admit_rate("p", 1, 60, T0), s.emergency_stop, lambda: s.is_revoked("p")):
            with self.assertRaises(SecurityStateUnavailable):
                call()

    def test_firewall_blocks_when_state_is_unavailable(self):
        from agentshield.platform.communication import CommunicationFirewall
        from agentshield.tests.test_platform_communication import CommunicationFirewallTests

        def broken():
            raise self.psycopg.OperationalError("down")
        case = CommunicationFirewallTests("test_authorized_message_is_allowed_and_audited_without_payload")
        case.setUp()
        fw = CommunicationFirewall(case.policy, case.registry, clock=case.clock,
                                   state=PostgresSecurityState(broken, prefix=self.prefix))
        env = case.message()
        from agentshield.platform.communication import sign_message
        verdict = fw.inspect(env, sign_message(case.keys["planner"], env))
        self.assertEqual(verdict.reasons, ("security_state_unavailable",))

    def test_shared_state_blocks_cross_worker_replay(self):
        from agentshield.platform.communication import CommunicationFirewall, sign_message
        from agentshield.tests.test_platform_communication import CommunicationFirewallTests

        case = CommunicationFirewallTests("test_authorized_message_is_allowed_and_audited_without_payload")
        case.setUp()
        fw1 = CommunicationFirewall(case.policy, case.registry, clock=case.clock, state=self.make())
        fw2 = CommunicationFirewall(case.policy, case.registry, clock=case.clock, state=self.make())
        env = case.message()
        sig = sign_message(case.keys["planner"], env)
        self.assertEqual(fw1.inspect(env, sig).reasons, ("authorized",))
        self.assertEqual(fw2.inspect(env, sig).reasons, ("replayed_message",))


if __name__ == "__main__":
    unittest.main()
