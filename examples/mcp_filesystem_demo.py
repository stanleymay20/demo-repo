"""Live demo: real MCP client -> AgentShield gateway -> @modelcontextprotocol/server-filesystem."""
import json, os, sys, threading, time, tempfile
from pathlib import Path
import anyio
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentshield.gateway.governor import StateDir, ApprovalQueue, REVIEW_KEY_ID, export_stream
from agentshield.platform.review import ReviewSigner
from agentshield.platform.receipts import load_bundle

PASS = "demo passphrase long enough 1"
tmp = Path(tempfile.mkdtemp())
allowed = Path(os.environ.get("DEMO_ALLOWED_DIR", "/tmp/fsdemo/allowed")); (allowed / "hello.txt").write_text("hi from disk")
state = StateDir(tmp / "state"); state.init_keys(PASS.encode())
policy = tmp / "p.json"; policy.write_text(Path(__file__).with_name("gateway-policy.json").read_text())
params = StdioServerParameters(command=sys.executable, args=["-m", "agentshield.cli", "gateway", "--state", str(state.root),
    "--policy", str(policy), "--", os.environ.get("FS_SERVER", "/tmp/fsdemo/node_modules/.bin/mcp-server-filesystem"), str(allowed)],
    env={**os.environ, "AGENTSHIELD_KEY_PASSPHRASE": PASS, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}, cwd=str(Path(__file__).resolve().parents[1]))
q = ApprovalQueue(state)
signer = ReviewSigner({REVIEW_KEY_ID: state.key_store(PASS.encode()).load(REVIEW_KEY_ID).reveal()}, active_key_id=REVIEW_KEY_ID)
def reviewer():
    for _ in range(400):
        for p in q.list_pending():
            print("  [human] pending:", p["tool"], p["capabilities"], "->", "approve")
            q.approve(p["request_id"], reviewer="demo", signer=signer); return
        time.sleep(0.05)
async def go():
    async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
        await s.initialize()
        names = sorted(t.name for t in (await s.list_tools()).tools)
        print("tools visible to agent:", names)
        res = await s.call_tool("read_text_file", {"path": str(allowed / "hello.txt")}); print("read_text_file:", res.isError, res.content[0].text[:60])
        res = await s.call_tool("move_file", {"source": str(allowed / "hello.txt"), "destination": str(allowed / "x.txt")}); print("move_file (not in policy):", res.isError, res.content[0].text[:90])
        threading.Thread(target=reviewer, daemon=True).start()
        res = await s.call_tool("write_file", {"path": str(allowed / "new.txt"), "content": "approved write"}); print("write_file (reviewed):", res.isError, res.content[0].text[:60])
        return json.loads((await s.call_tool("move_file", {"source": "a", "destination": "b"})).content[0].text)["stream_id"]
stream = anyio.run(go)
b = load_bundle(export_stream(state, stream))
print("decisions:", [r.event["decision"] for r in b.records if r.record_type == "policy_decision"])
print("files:", sorted(p.name for p in allowed.iterdir()))
