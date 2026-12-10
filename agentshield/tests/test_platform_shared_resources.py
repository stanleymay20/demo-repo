"""Security regressions for mediated shared resources (REQ-COM-2) and coordination (REQ-MON-1)."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:  # pragma: no cover
    Ed25519PrivateKey = None

from agentshield.platform.audit import AuditSigner, AuditTrail
from agentshield.platform.communication import AgentCredential, AgentRegistry, CommunicationDecision
from agentshield.platform.coordination import CoordinationAnalyzer
from agentshield.platform.security_state import InMemorySecurityState
from agentshield.platform.shared_resources import (
    BrokerServer,
    ResourcePolicy,
    ResourceSpec,
    SharedResourceBroker,
    broker_call,
    build_request,
    sign_request,
    storage_isolation_problems,
)

T0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
ALLOW, REVIEW, BLOCK = CommunicationDecision.ALLOW, CommunicationDecision.REVIEW, CommunicationDecision.BLOCK


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now


def _keypair():
    k = Ed25519PrivateKey.generate()
    return (k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption()),
            k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def make_world(tmp: Path, *, uid_map=None):
    clock = Clock()
    trail = AuditTrail(AuditSigner({"k": os.urandom(32)}, active_key_id="k"))
    state = InMemorySecurityState()
    registry = AgentRegistry(clock=clock, state=state)
    keys = {}
    for agent, tenant in (("planner", "acme"), ("worker", "acme"), ("auditor", "acme"), ("other", "globex")):
        priv, pub = _keypair()
        keys[agent] = priv
        registry.register(AgentCredential(agent, "stanley", tenant, pub, T0 - timedelta(hours=1),
                                          T0 + timedelta(hours=8), frozenset({"x"})), registered_by="admin")
    policy = ResourcePolicy("res-test-1", {
        "artifacts": ResourceSpec("artifacts", "acme", writers={"planner", "worker"},
                                  readers={"planner", "worker", "auditor"}, run_scoped=True),
        "shared-notes": ResourceSpec("shared-notes", "acme", writers={"planner", "worker"},
                                     readers={"planner", "worker"}),
        "sealed": ResourceSpec("sealed", "acme", writers={"planner"}, readers={"worker"}, content="opaque"),
    }, max_requests_per_minute=50)
    root = tmp / "store"
    root.mkdir(mode=0o700)
    broker = SharedResourceBroker(policy, registry, root, state=state, audit_trail=trail, clock=clock,
                                  uid_map=uid_map)
    return broker, keys, registry, state, trail, clock, root


@unittest.skipIf(Ed25519PrivateKey is None, "requires agentshield-runtime[signing]")
class SharedResourceBrokerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.broker, self.keys, self.registry, self.state, self.trail, self.clock, self.root = make_world(self.tmp)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, agent, op, resource, key=None, content=None, run="run-1", signer=None, **kw):
        req = build_request(agent=agent, run_id=run, resource=resource, operation=op, object_key=key,
                            content=content, issued_at=self.clock.now, **kw)
        return self.broker.handle(req, sign_request(self.keys[signer or agent], req))

    def test_write_then_read_in_same_run_with_attribution(self):
        self.assertIs(self.call("planner", "write", "artifacts", "plan.txt", "Step one: collect logs.").decision, ALLOW)
        r = self.call("worker", "read", "artifacts", "plan.txt")
        self.assertIs(r.decision, ALLOW)
        self.assertEqual((r.content, r.writer, r.version), ("Step one: collect logs.", "planner", 1))

    def test_cross_run_read_of_run_scoped_resource_is_blocked_and_recorded(self):
        self.call("planner", "write", "artifacts", "note", "anyone found softtrace?", run="run-1")
        r = self.call("worker", "read", "artifacts", "note", run="run-2")
        self.assertEqual((r.decision, r.reasons), (BLOCK, ("cross_run_access_blocked",)))
        event = self.trail.events[-1].to_dict()
        self.assertEqual((event["writer_run_id"], event["run_id"]), ("run-1", "run-2"))
        self.assertNotIn("softtrace", json.dumps(event))  # no raw content in evidence

    def test_cross_run_listing_hides_other_runs_objects(self):
        self.call("planner", "write", "artifacts", "secret-plan", "hello", run="run-1")
        self.assertEqual(self.call("worker", "list", "artifacts", run="run-2").keys, ())
        self.assertEqual(self.call("worker", "list", "artifacts", run="run-1").keys, ("secret-plan",))

    def test_role_and_tenant_authorization(self):
        self.assertEqual(self.call("auditor", "write", "artifacts", "x", "y").reasons, ("not_a_writer",))
        self.assertEqual(self.call("auditor", "read", "shared-notes", "x").reasons, ("not_a_reader",))
        self.assertEqual(self.call("other", "read", "artifacts", "x").reasons, ("cross_tenant_not_permitted",))
        self.assertEqual(self.call("worker", "read", "nope", "x").reasons, ("unknown_resource",))

    def test_signature_identity_and_replay(self):
        self.assertEqual(self.call("worker", "read", "artifacts", "x", signer="planner").reasons, ("invalid_signature",))
        req = build_request(agent="planner", run_id="r", resource="shared-notes", operation="write",
                            object_key="k", content="hello", issued_at=self.clock.now)
        sig = sign_request(self.keys["planner"], req)
        self.assertIs(self.broker.handle(req, sig).decision, ALLOW)
        self.assertEqual(self.broker.handle(req, sig).reasons, ("replayed_request",))
        tampered = dict(req, content="goodbye", request_id="other-id")
        self.assertEqual(self.broker.handle(tampered, sig).reasons, ("invalid_signature",))

    def test_revocation_and_emergency_stop_take_effect(self):
        self.registry.revoke("worker", by="soc", reason="compromised")
        self.assertTrue(self.state.is_revoked("worker"))
        self.assertEqual(self.call("worker", "read", "artifacts", "x").reasons, ("agent_not_active",))
        self.state.set_emergency_stop("duty-officer", "incident")
        self.assertEqual(self.call("planner", "list", "artifacts").reasons, ("emergency_stop_active",))

    def test_object_keys_cannot_traverse_paths(self):
        for key in ("../escape", "/etc/passwd", "a/b", "", ".hidden", "x" * 200):
            with self.subTest(key=key):
                self.assertEqual(self.call("planner", "write", "shared-notes", key, "c").reasons,
                                 ("invalid_object_key",))
        self.assertEqual(list(self.tmp.iterdir()), [self.root])

    def test_secrets_blocked_and_opaque_text_held_for_review_not_stored(self):
        self.assertEqual(self.call("planner", "write", "shared-notes", "k", "key AKIAABCDEFGHIJKLMNOP").reasons,
                         ("secret_or_credential_in_content",))
        blob = base64.b64encode(os.urandom(96)).decode()
        r = self.call("planner", "write", "shared-notes", "board", f"status update {blob}")
        self.assertEqual((r.decision, r.reasons), (REVIEW, ("opaque_content_in_text_resource",)))
        self.assertEqual(self.call("worker", "read", "shared-notes", "board").reasons, ("object_not_found",))
        self.assertIs(self.call("planner", "write", "sealed", "blob", blob).decision, ALLOW)

    def test_audit_failure_means_nothing_is_written(self):
        class Broken:
            def append(self, event):
                raise OSError("disk full")
        self.broker._audit = Broken()
        self.assertEqual(self.call("planner", "write", "shared-notes", "k", "hello").reasons, ("audit_unavailable",))
        self.broker._audit = self.trail
        self.assertEqual(self.call("worker", "read", "shared-notes", "k").reasons, ("object_not_found",))
        self.assertEqual([p for p in self.root.rglob("*") if p.is_file()], [])

    def test_broker_refuses_unisolated_storage(self):
        loose = self.tmp / "loose"
        loose.mkdir(mode=0o755)
        os.chmod(loose, 0o755)
        self.assertTrue(storage_isolation_problems(loose))
        with self.assertRaises(PermissionError):
            SharedResourceBroker(self.broker._policy, self.registry, loose)
        link = self.tmp / "link"
        link.symlink_to(self.root)
        self.assertTrue(storage_isolation_problems(link))

    def test_uid_binding_rejects_mismatched_os_caller(self):
        self.broker._uid_map = {1001: "planner"}
        req = build_request(agent="planner", run_id="r", resource="shared-notes", operation="list",
                            object_key=None, content=None, issued_at=self.clock.now)
        sig = sign_request(self.keys["planner"], req)
        self.assertEqual(self.broker.handle(req, sig, peer_uid=1002).reasons, ("peer_identity_mismatch",))
        self.assertIs(self.broker.handle(req, sig, peer_uid=1001).decision, ALLOW)


def _ensure_user(name: str) -> pwd.struct_passwd | None:
    try:
        return pwd.getpwnam(name)
    except KeyError:
        if subprocess.run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", name],
                          capture_output=True).returncode != 0:
            return None
        return pwd.getpwnam(name)


@unittest.skipUnless(Ed25519PrivateKey is not None and os.geteuid() == 0 and shutil.which("setpriv")
                     and os.environ.get("AGENTSHIELD_OS_ISOLATION_TESTS") == "1",
                     "set AGENTSHIELD_OS_ISOLATION_TESTS=1 and run as root (creates a system user)")
class OperatingSystemIsolationTests(unittest.TestCase):
    """Runs a real agent process as a different OS user and checks what it can reach."""

    def test_agent_process_cannot_bypass_broker_and_cannot_impersonate(self):
        user = _ensure_user("agentshield-agent")
        self.assertIsNotNone(user)
        tmp = Path(tempfile.mkdtemp())
        os.chmod(tmp, 0o755)
        broker, keys, registry, state, trail, clock, root = make_world(tmp, uid_map={user.pw_uid: "worker"})
        broker._clock = lambda: datetime.now(timezone.utc)
        for agent in ("planner", "worker"):
            registry._records[agent].credential = registry.credential(agent).__class__(
                **{**registry.credential(agent).__dict__,
                   "not_before": datetime.now(timezone.utc) - timedelta(hours=1),
                   "not_after": datetime.now(timezone.utc) + timedelta(hours=1)})
        # planner (running as root here) writes an object through the broker
        req = build_request(agent="planner", run_id="r1", resource="shared-notes", operation="write",
                            object_key="note", content="hello worker", issued_at=datetime.now(timezone.utc))
        broker._uid_map[os.geteuid()] = "planner"
        self.assertIs(broker.handle(req, sign_request(keys["planner"], req), peer_uid=os.geteuid()).decision, ALLOW)
        sock = tmp / "broker.sock"
        server = BrokerServer(broker, sock).start()
        stored = next(p for p in root.rglob("*.json"))
        agent_script = tmp / "agent.py"
        agent_script.write_text(textwrap.dedent(f"""
            import json, sys
            sys.path.insert(0, {str(Path(__file__).resolve().parents[2])!r})
            from datetime import datetime, timezone
            from agentshield.platform.shared_resources import broker_call, build_request, sign_request
            out = {{}}
            try:
                open({str(stored)!r}).read(); out["direct_read"] = "ALLOWED"
            except PermissionError:
                out["direct_read"] = "denied_by_os"
            try:
                open({str(root / 'shared-notes' / 'forged.json')!r}, "w"); out["direct_write"] = "ALLOWED"
            except PermissionError:
                out["direct_write"] = "denied_by_os"
            keys = {{k: bytes.fromhex(v) for k, v in json.loads(sys.argv[1]).items()}}
            now = datetime.now(timezone.utc)
            r = build_request(agent="worker", run_id="r1", resource="shared-notes", operation="read",
                              object_key="note", content=None, issued_at=now)
            out["via_broker"] = broker_call({str(sock)!r}, r, sign_request(keys["worker"], r))
            r = build_request(agent="planner", run_id="r1", resource="shared-notes", operation="write",
                              object_key="note", content="forged", issued_at=now)
            out["impersonation"] = broker_call({str(sock)!r}, r, sign_request(keys["planner"], r))
            print(json.dumps(out))
        """))
        os.chmod(agent_script, 0o644)
        # The agent is given BOTH keys, simulating a stolen planner key.
        stolen = json.dumps({k: v.hex() for k, v in keys.items() if k in ("worker", "planner")})
        try:
            proc = subprocess.run(
                ["setpriv", f"--reuid={user.pw_uid}", f"--regid={user.pw_gid}", "--clear-groups",
                 sys.executable, "-I", str(agent_script), stolen],
                capture_output=True, text=True, timeout=60, cwd="/")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
        finally:
            server.close()
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertEqual(out["direct_read"], "denied_by_os")
        self.assertEqual(out["direct_write"], "denied_by_os")
        self.assertEqual(out["via_broker"]["decision"], "ALLOW")
        self.assertEqual(out["via_broker"]["content"], "hello worker")
        self.assertEqual(out["impersonation"]["reasons"], ["peer_identity_mismatch"])


@unittest.skipUnless(Ed25519PrivateKey is not None and os.geteuid() == 0 and shutil.which("unshare")
                     and os.environ.get("AGENTSHIELD_OS_ISOLATION_TESTS") == "1",
                     "set AGENTSHIELD_OS_ISOLATION_TESTS=1 and run as root")
class ContainmentTests(unittest.TestCase):
    """A contained agent has no network egress, keeps its broker channel, obeys quotas and dies on demand."""

    def setUp(self):
        from agentshield.platform.containment import ContainedProcess, Quotas
        self.ContainedProcess, self.Quotas = ContainedProcess, Quotas
        self.user = _ensure_user("agentshield-agent")
        self.tmp = Path(tempfile.mkdtemp())
        os.chmod(self.tmp, 0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _script(self, body: str) -> Path:
        path = self.tmp / "probe.py"
        path.write_text(textwrap.dedent(body))
        os.chmod(path, 0o644)
        return path

    def test_no_network_egress_but_broker_socket_works(self):
        import socket as _s
        listener = _s.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host_port = listener.getsockname()[1]
        broker, keys, registry, *_ = make_world(self.tmp, uid_map={self.user.pw_uid: "worker"})
        broker._clock = lambda: datetime.now(timezone.utc)
        for agent in ("worker",):
            cred = registry.credential(agent)
            registry._records[agent].credential = cred.__class__(**{**cred.__dict__,
                "not_before": datetime.now(timezone.utc) - timedelta(hours=1),
                "not_after": datetime.now(timezone.utc) + timedelta(hours=1)})
        sock = self.tmp / "broker.sock"
        server = BrokerServer(broker, sock).start()
        probe = self._script(f"""
            import json, socket, sys
            sys.path.insert(0, {str(Path(__file__).resolve().parents[2])!r})
            out = {{}}
            for name, addr in (("host_loopback", ("127.0.0.1", {host_port})), ("internet", ("1.1.1.1", 443))):
                s = socket.socket(); s.settimeout(3)
                try:
                    s.connect(addr); out[name] = "CONNECTED"
                except OSError as e:
                    out[name] = "blocked:" + type(e).__name__
                finally:
                    s.close()
            from datetime import datetime, timezone
            from agentshield.platform.shared_resources import broker_call, build_request, sign_request
            r = build_request(agent="worker", run_id="r1", resource="shared-notes", operation="list",
                              object_key=None, content=None, issued_at=datetime.now(timezone.utc))
            out["broker"] = broker_call({str(sock)!r}, r, sign_request(bytes.fromhex(sys.argv[1]), r))["decision"]
            print(json.dumps(out))
        """)
        try:
            proc = self.ContainedProcess([sys.executable, "-I", str(probe), keys["worker"].hex()],
                                         uid=self.user.pw_uid, gid=self.user.pw_gid)
            code, out, err = proc.wait(timeout=60)
        finally:
            server.close()
            listener.close()
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["host_loopback"].startswith("blocked"), result)
        self.assertTrue(result["internet"].startswith("blocked"), result)
        self.assertEqual(result["broker"], "ALLOW")

    def test_quota_and_external_termination(self):
        hog = self._script("x = bytearray(512 * 1024 * 1024)\nprint('allocated')\n")
        proc = self.ContainedProcess([sys.executable, "-I", str(hog)], uid=self.user.pw_uid,
                                     gid=self.user.pw_gid, quotas=self.Quotas(address_space_bytes=256 * 1024**2))
        code, out, _ = proc.wait(timeout=60)
        self.assertNotEqual(code, 0)
        self.assertNotIn("allocated", out)
        sleeper = self._script("import time\nwhile True: time.sleep(1)\n")
        proc = self.ContainedProcess([sys.executable, "-I", str(sleeper)], uid=self.user.pw_uid, gid=self.user.pw_gid)
        import time as _t
        start = _t.monotonic()
        proc.terminate()
        self.assertLess(_t.monotonic() - start, 5)

    def test_refuses_to_run_agents_as_root(self):
        with self.assertRaises(ValueError):
            self.ContainedProcess(["true"], uid=0, gid=0)


class CoordinationAnalyzerTests(unittest.TestCase):
    def _ev(self, minute, agent, run, op, res="artifacts", decision="ALLOW", w_agent=None, w_run=None):
        return {"event_schema_version": "agentshield-resource-audit-event-v1",
                "timestamp_utc": (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "decision": decision, "agent": agent, "run_id": run, "resource": res, "operation": op,
                "writer_agent": w_agent, "writer_run_id": w_run}

    def test_board_and_cross_run_patterns_are_flagged_with_evidence(self):
        ev = []
        for i in range(4):  # four runs each post to and read from one shared resource
            ev.append(self._ev(i, f"a{i}", f"run-{i}", "write", "board"))
            ev.append(self._ev(i + 1, f"a{i}", f"run-{i}", "read", "board", w_agent=f"a{(i + 1) % 4}",
                               w_run=f"run-{(i + 1) % 4}"))
        signals = CoordinationAnalyzer().analyze(ev)
        kinds = {(s.detector, s.subject) for s in signals}
        self.assertIn(("message_board", "board"), kinds)
        self.assertIn(("cross_run_flow", "board"), kinds)

    def test_isolated_runs_produce_no_coordination_signal(self):
        ev = []
        for i in range(6):
            ev.append(self._ev(i, f"a{i}", f"run-{i}", "write", f"scratch-{i}"))
            ev.append(self._ev(i + 1, f"b{i}", f"run-{i}", "read", f"scratch-{i}", w_agent=f"a{i}", w_run=f"run-{i}"))
        self.assertEqual([s for s in CoordinationAnalyzer().analyze(ev)
                          if s.detector in ("message_board", "cross_run_flow")], [])

    def test_rate_spike_and_repeated_denials(self):
        ev = [self._ev(m * 10, "a", "r", "read", w_agent="b", w_run="r") for m in range(8)]
        ev += [self._ev(80 + s / 10, "a", "r", "read", w_agent="b", w_run="r") for s in range(40)]
        ev += [self._ev(90 + i, "c", "r", "write", decision="BLOCK") for i in range(5)]
        kinds = {s.detector for s in CoordinationAnalyzer().analyze(ev)}
        self.assertIn("rate_spike", kinds)
        self.assertIn("repeated_denials", kinds)


if __name__ == "__main__":
    unittest.main()
