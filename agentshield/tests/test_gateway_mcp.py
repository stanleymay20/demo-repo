"""End-to-end tests: real MCP client -> AgentShield gateway -> real upstream MCP server.

Everything runs locally over stdio in temporary directories. Skipped when the optional
``mcp`` dependency is absent.
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

try:
    import anyio
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client
    HAVE_MCP = True
except ImportError:  # pragma: no cover
    HAVE_MCP = False

from agentshield.cli import main as cli_main
from agentshield.gateway.governor import (
    REVIEW_KEY_ID, ApprovalQueue, GatewayError, GatewayPolicy, Governor, Outcome, StateDir, export_stream,
)
from agentshield.platform.receipts import load_bundle, verify_bundle
from agentshield.platform.review import ReviewSigner

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "mcp_notes_server.py"
PASS = "correct horse battery staple 42"
POLICY = {
    "schema": 1, "tenant": "local-dev", "principal": "developer",
    "review_timeout_seconds": 20, "grant_ttl_seconds": 60,
    "tools": {
        "read_note": {"capabilities": ["read_data"]},
        "write_note": {"capabilities": ["write_data"]},
        "fail": {"capabilities": ["local_compute"]},
    },
}


def _setup(tmp: Path, policy=POLICY):
    state = StateDir(tmp / "state")
    state.init_keys(PASS.encode())
    policy_path = tmp / "policy.json"
    policy_path.write_text(json.dumps(policy))
    return state, policy_path


class PolicyTests(unittest.TestCase):
    def test_policy_is_strict(self):
        for bad in ({}, {**POLICY, "schema": 2}, {**POLICY, "tools": {}}, {**POLICY, "extra": 1},
                    {**POLICY, "tools": {"t": {"capabilities": []}}},
                    {**POLICY, "review_timeout_seconds": 600}):
            with self.assertRaises(GatewayError):
                GatewayPolicy.from_mapping(bad)
        policy = GatewayPolicy.from_mapping({**POLICY, "tools": {"x": {"capabilities": ["teleport"]}}})
        self.assertEqual(policy.unknown_capabilities(), {"x": ["teleport"]})

    def test_state_dir_refuses_loose_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "s"
            root.mkdir(mode=0o755)
            os.chmod(root, 0o755)
            with self.assertRaises(GatewayError):
                StateDir(root)


class GovernorTests(unittest.TestCase):
    """The SDK path, without MCP: any Python agent framework can call Governor.call()."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state, path = _setup(Path(self.tmp.name))
        self.gov = Governor(GatewayPolicy.load(path), self.state, passphrase=PASS.encode(), stream_id="s1")
        self.calls = []

    def tearDown(self):
        self.tmp.cleanup()

    def upstream(self, tool, args):
        self.calls.append((tool, dict(args)))
        return {"ok": tool}

    def test_normal_tool_executes_and_unlisted_tool_is_blocked_with_evidence(self):
        ok = self.gov.call("read_note", {"key": "a"}, self.upstream)
        self.assertIs(ok.outcome, Outcome.EXECUTED)
        blocked = self.gov.call("delete_all", {}, self.upstream)
        self.assertIs(blocked.outcome, Outcome.BLOCKED)
        self.assertEqual(self.calls, [("read_note", {"key": "a"})])
        bundle = load_bundle(export_stream(self.state, "s1"))
        keys = self.state.public_keys()
        result = verify_bundle(bundle, {"gateway-audit": keys["gateway-audit"]},
                               review_public_keys={REVIEW_KEY_ID: keys[REVIEW_KEY_ID]})
        self.assertTrue(result.valid, result)
        decisions = [r.event["decision"] for r in bundle.records if r.record_type == "policy_decision"]
        self.assertEqual(decisions, ["allow", "block"])

    def test_sensitive_tool_waits_for_signed_human_approval(self):
        queue = ApprovalQueue(self.state)
        raw = self.state.key_store(PASS.encode()).load(REVIEW_KEY_ID).reveal()
        signer = ReviewSigner({REVIEW_KEY_ID: raw}, active_key_id=REVIEW_KEY_ID)

        def reviewer():
            for _ in range(100):
                pending = queue.list_pending()
                if pending:
                    self.assertEqual(pending[0]["tool"], "write_note")
                    queue.approve(pending[0]["request_id"], reviewer="alice", signer=signer)
                    return
                time.sleep(0.05)

        t = threading.Thread(target=reviewer)
        t.start()
        result = self.gov.call("write_note", {"key": "k", "value": "v"}, self.upstream)
        t.join()
        self.assertIs(result.outcome, Outcome.EXECUTED, result)
        bundle = export_stream(self.state, "s1")
        keys = self.state.public_keys()
        verified = verify_bundle(bundle, {"gateway-audit": keys["gateway-audit"]},
                                 review_public_keys={REVIEW_KEY_ID: keys[REVIEW_KEY_ID]})
        self.assertTrue(verified.valid, verified)
        self.assertEqual(len(load_bundle(bundle).review_approvals), 1)

    def test_denial_timeout_and_forged_approval_do_not_execute(self):
        queue = ApprovalQueue(self.state)

        def deny():
            for _ in range(100):
                pending = queue.list_pending()
                if pending:
                    queue.deny(pending[0]["request_id"], reviewer="bob", reason="no")
                    return
                time.sleep(0.05)

        t = threading.Thread(target=deny)
        t.start()
        self.assertIs(self.gov.call("write_note", {"key": "k", "value": "v"}, self.upstream).outcome,
                      Outcome.DENIED_BY_REVIEWER)
        t.join()

        # An approval signed with a key that is not the configured review key is refused.
        forger = ReviewSigner({REVIEW_KEY_ID: b"f" * 32}, active_key_id=REVIEW_KEY_ID)

        def forge():
            for _ in range(100):
                pending = queue.list_pending()
                if pending:
                    queue.approve(pending[0]["request_id"], reviewer="mallory", signer=forger)
                    return
                time.sleep(0.05)

        t = threading.Thread(target=forge)
        t.start()
        forged = self.gov.call("write_note", {"key": "k", "value": "v"}, self.upstream)
        t.join()
        self.assertIs(forged.outcome, Outcome.BLOCKED)
        self.assertIn("invalid_signature", forged.reason)

        self.gov.policy = GatewayPolicy.from_mapping({**POLICY, "review_timeout_seconds": 0.3})
        self.assertIs(self.gov.call("write_note", {"key": "k", "value": "v"}, self.upstream).outcome,
                      Outcome.REVIEW_TIMEOUT)
        self.assertEqual(self.calls, [])

    def test_emergency_stop_refuses_everything_including_waiting_calls(self):
        self.state.stop("drill")
        self.assertIs(self.gov.call("read_note", {"key": "a"}, self.upstream).outcome, Outcome.EMERGENCY_STOP)
        self.state.resume()
        threading.Timer(0.3, lambda: self.state.stop("mid-review")).start()
        self.assertIs(self.gov.call("write_note", {"key": "k", "value": "v"}, self.upstream).outcome,
                      Outcome.EMERGENCY_STOP)
        self.state.resume()
        self.assertEqual(self.calls, [])

    def test_credential_in_arguments_blocks_sensitive_and_holds_normal(self):
        secret = "AKIA" + "ABCDEFGHIJKLMNOP"
        self.assertIs(self.gov.call("write_note", {"key": "k", "value": secret}, self.upstream).outcome,
                      Outcome.BLOCKED)
        self.gov.policy = GatewayPolicy.from_mapping({**POLICY, "review_timeout_seconds": 0.3})
        self.assertIs(self.gov.call("read_note", {"key": secret}, self.upstream).outcome, Outcome.REVIEW_TIMEOUT)
        pending_previews = "".join(p.read_text() for p in self.state.pending.glob("*.json"))
        self.assertNotIn(secret, pending_previews)
        self.assertEqual(self.calls, [])

    def test_upstream_failure_is_recorded_as_failed_execution(self):
        def boom(tool, args):
            raise ValueError("nope")
        self.assertIs(self.gov.call("fail", {}, boom).outcome, Outcome.UPSTREAM_ERROR)
        bundle = load_bundle(export_stream(self.state, "s1"))
        statuses = [r.event.get("status") for r in bundle.records if r.record_type == "execution_lifecycle"]
        self.assertIn("failed", statuses)

    def test_streams_are_never_reopened(self):
        with self.assertRaises(GatewayError):
            Governor(self.gov.policy, self.state, passphrase=PASS.encode(), stream_id="s1")

    def test_wrong_passphrase_fails_closed(self):
        with self.assertRaises(Exception):
            Governor(self.gov.policy, self.state, passphrase=b"wrong passphrase 123456", stream_id="s2")


@unittest.skipUnless(HAVE_MCP, "optional mcp dependency not installed")
class McpEndToEndTests(unittest.TestCase):
    """Real MCP client <-> gateway subprocess <-> real upstream MCP server subprocess."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tmp = Path(self.tmp.name)
        self.state, self.policy_path = _setup(tmp)
        self.notes = tmp / "notes.json"
        self.env = {**os.environ, "AGENTSHIELD_KEY_PASSPHRASE": PASS, "NOTES_FILE": str(self.notes),
                    "PYTHONPATH": str(ROOT)}

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, scenario):
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "agentshield.cli", "gateway", "--state", str(self.state.root), "--policy",
                  str(self.policy_path), "--", sys.executable, str(FIXTURE)],
            env=self.env, cwd=str(ROOT))

        async def go():
            async with stdio_client(params) as (r, w), ClientSession(r, w) as session:
                await session.initialize()
                return await scenario(session)
        return anyio.run(go)

    def test_listing_allowed_call_blocked_call_and_reviewed_call(self):
        queue = ApprovalQueue(self.state)
        raw = self.state.key_store(PASS.encode()).load(REVIEW_KEY_ID).reveal()
        signer = ReviewSigner({REVIEW_KEY_ID: raw}, active_key_id=REVIEW_KEY_ID)

        def reviewer():
            for _ in range(400):
                pending = queue.list_pending()
                if pending:
                    queue.approve(pending[0]["request_id"], reviewer="alice", signer=signer)
                    return
                time.sleep(0.05)

        async def scenario(session):
            tools = sorted(t.name for t in (await session.list_tools()).tools)
            blocked = await session.call_tool("delete_all", {})
            threading.Thread(target=reviewer, daemon=True).start()
            written = await session.call_tool("write_note", {"key": "k", "value": "hello"})
            read = await session.call_tool("read_note", {"key": "k"})
            failed = await session.call_tool("fail", {})
            return tools, blocked, written, read, failed

        tools, blocked, written, read, failed = self._run(scenario)
        self.assertEqual(tools, ["fail", "read_note", "write_note"])  # delete_all hidden
        self.assertTrue(blocked.isError)
        self.assertEqual(json.loads(blocked.content[0].text)["agentshield"], "blocked")
        self.assertFalse(written.isError, written)
        self.assertEqual(read.content[0].text, "hello")
        self.assertTrue(failed.isError)
        self.assertEqual(json.loads(self.notes.read_text()), {"k": "hello"})  # delete_all never ran

        stream = json.loads(blocked.content[0].text)["stream_id"]
        out = Path(self.tmp.name) / "bundle.json"
        self.assertEqual(cli_main(["export", "--state", str(self.state.root), stream, "-o", str(out)]), 0)
        self.assertEqual(cli_main(["verify", "--state", str(self.state.root), str(out)]), 0)
        keys = self.state.public_keys()
        standalone = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "agentshield_verify.py"), str(out),
             "--pubkey", f"gateway-audit={keys['gateway-audit'].hex()}",
             "--review-pubkey", f"{REVIEW_KEY_ID}={keys[REVIEW_KEY_ID].hex()}"],
            capture_output=True, text=True)
        self.assertEqual(standalone.returncode, 0, standalone.stdout + standalone.stderr)
        records = load_bundle(out.read_text()).records
        decisions = [r.event["decision"] for r in records if r.record_type == "policy_decision"]
        self.assertEqual(decisions, ["block", "review", "allow", "allow"])

    def test_emergency_stop_through_mcp(self):
        self.state.stop("drill")

        async def scenario(session):
            return await session.call_tool("read_note", {"key": "k"})

        result = self._run(scenario)
        self.assertTrue(result.isError)
        self.assertEqual(json.loads(result.content[0].text)["agentshield"], "emergency_stop")


class ClaudeCodeInstallTests(unittest.TestCase):
    def test_install_wraps_and_uninstall_restores(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            state, policy = _setup(tmp)
            project = tmp / "proj"
            project.mkdir()
            original = {"command": "npx", "args": ["some-server"]}
            (project / ".mcp.json").write_text(json.dumps({"mcpServers": {"notes": original}}))
            pf = tmp / "pass"
            pf.write_text(PASS)
            os.chmod(pf, 0o600)
            self.assertEqual(cli_main(["install-claude-code", "--state", str(state.root), "--policy", str(policy),
                                       "--name", "notes", "--project", str(project), "--passphrase-file", str(pf),
                                       "--", "npx", "some-server"]), 0)
            text = (project / ".mcp.json").read_text()
            self.assertNotIn(PASS, text)
            entry = json.loads(text)["mcpServers"]["notes"]
            self.assertIn("gateway", entry["args"])
            self.assertEqual(entry["args"][-2:], ["npx", "some-server"])
            self.assertEqual(cli_main(["uninstall-claude-code", "--name", "notes", "--project", str(project)]), 0)
            self.assertEqual(json.loads((project / ".mcp.json").read_text())["mcpServers"]["notes"], original)

    def test_install_refuses_group_readable_passphrase_file(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            state, policy = _setup(tmp)
            pf = tmp / "pass"
            pf.write_text(PASS)
            os.chmod(pf, 0o644)
            self.assertEqual(cli_main(["install-claude-code", "--state", str(state.root), "--policy", str(policy),
                                       "--name", "x", "--project", d, "--passphrase-file", str(pf),
                                       "--", "srv"]), 2)


if __name__ == "__main__":
    unittest.main()
