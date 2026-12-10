# AgentShield MCP gateway: developer preview

**Status:** developer preview. It has not had an independent security review, and the stability of its interfaces is not guaranteed.

## What it does, and what it does not do

The gateway runs as an MCP server in front of **one** upstream MCP server. Your agent connects to the gateway instead of the upstream server. For every tool call, the gateway:

1. Refuses the call if the emergency stop is active.
2. Looks up the tool's capabilities in **your** policy file. The agent never supplies them. Tools that are not listed are hidden from `tools/list`, and any call to one is refused.
3. Mints a single-use grant bound to that exact call: the tool, its manifest and a digest of the arguments.
4. Evaluates the call with the AgentShield policy engine. The signed decision is written to disk (fsync) **before** anything runs.
5. Holds REVIEW decisions until a human approves them with the review key (`agentshield approve`). If the human denies the request, or the timeout passes, the call is refused.
6. Forwards the call upstream only from inside the strict-evidence executor. It records whether the call succeeded or failed.

**What it does not protect against:**
- It governs only calls to the server it wraps. It does **not** see or stop:
  - Claude Code's built-in tools (Bash, Edit, Write, WebFetch, …)
  - Other MCP servers you have not wrapped
  - Direct network access by the agent or its host
  - Anything the upstream server does by itself
- It is not a sandbox. To contain execution itself, run the upstream server under OS isolation. See `SHARED_RESOURCES_AND_CONTAINMENT_V1.md`.
- The built-in content check (`credential-pattern`) is narrow. It flags credential-shaped strings in arguments. It is **not** a prompt-injection classifier.
- In this preview, the gateway and the approver run as the same OS user on one machine. A separate approver identity means keeping the review key on another account or host. That is supported by design (only the public key is needed by the gateway) but is not packaged yet.

## Install

```bash
pip install -e '.[mcp]'          # from a checkout; adds the official MCP Python SDK (MIT)
```

## Quick start

```bash
umask 077
printf '%s' 'a long passphrase of at least 16 chars' > ~/.agentshield-pass && chmod 600 ~/.agentshield-pass
export AGENTSHIELD_KEY_PASSPHRASE_FILE=~/.agentshield-pass

agentshield init --state ~/.agentshield             # encrypted audit + review keys, public_keys.json
agentshield check-policy examples/gateway-policy.json
```

Example policy (`examples/gateway-policy.json`):

```json
{
  "schema": 1,
  "tenant": "my-team",
  "principal": "stanley",
  "review_timeout_seconds": 120,
  "grant_ttl_seconds": 300,
  "tools": {
    "read_file":  {"capabilities": ["read_data"]},
    "list_directory": {"capabilities": ["list_metadata"]},
    "write_file": {"capabilities": ["write_data"]}
  }
}
```

Read-only capabilities (`read_data`, `list_metadata`, `summarize`, `transform_text`, `classify_text`, `local_compute`) are allowed automatically. Sensitive capabilities (`write_data`, `delete_data`, `execute_command`, `network_access`, `send_message`, …) wait for a human. Capabilities outside the taxonomy are always sent to review. Any capability combined with credential-shaped arguments is blocked, if the action is sensitive, or sent to review otherwise.

### Wrap a server for Claude Code

```bash
cd my-project
agentshield install-claude-code --state ~/.agentshield --policy examples/gateway-policy.json \
  --name filesystem --passphrase-file ~/.agentshield-pass \
  -- npx -y @modelcontextprotocol/server-filesystem /path/to/allowed/dir
```

This writes or updates `.mcp.json` in the project. The passphrase is referenced by file path and never copied into it. If an entry with that name already existed, it is saved and restored by:

```bash
agentshield uninstall-claude-code --name filesystem
```

### Approvals and emergency stop (second terminal)

```bash
agentshield pending --state ~/.agentshield
agentshield approve --state ~/.agentshield req_XXXX --reviewer stanley
agentshield deny    --state ~/.agentshield req_XXXX --reviewer stanley --reason "not this file"
agentshield stop    --state ~/.agentshield --reason "investigating"   # refuses every call, including waiting ones
agentshield resume  --state ~/.agentshield
```

Approvals are Ed25519-signed and bound to the request, action, arguments, scope, manifest, policy version and the signed evaluation. Each approval can be used once and expires with the grant.

### Evidence

```bash
agentshield status --state ~/.agentshield                 # lists streams (one per gateway session)
agentshield export --state ~/.agentshield session-... -o bundle.json
agentshield verify --state ~/.agentshield bundle.json
python tools/agentshield_verify.py bundle.json --pubkey gateway-audit=<hex> --review-pubkey gateway-review=<hex>
```

## Python SDK (other agent frameworks)

```python
from agentshield.gateway import Governor, GatewayPolicy, StateDir, Outcome

gov = Governor(GatewayPolicy.load("policy.json"), StateDir("~/.agentshield"), passphrase=...)
result = gov.call("write_file", {"path": "a.txt", "text": "hi"}, upstream=lambda tool, args: my_tool(tool, args))
if result.outcome is not Outcome.EXECUTED:
    ...  # surface result.reason to the agent
```

The SDK enforces policy only for calls that your code sends through `Governor.call`. Calling your tool any other way bypasses it. That is a property of in-process SDKs, not something AgentShield can prevent.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `must be a directory owned by this user with mode 0700` | The state directory is shared or too open | `chmod 700` it, or pick a new path |
| `key could not be decrypted` | Wrong passphrase | Check `AGENTSHIELD_KEY_PASSPHRASE_FILE` |
| Tool missing from the agent's tool list | The tool is not in the policy | Add it with the right capabilities |
| `review_timeout` | No one approved in time | Use `agentshield pending`, then approve; or raise the timeout (it must stay below `grant_ttl_seconds`) |
| `evidence stream already exists` | The stream id was reused | Streams are never reopened. Start a new session |

## Recovery runbook

1. **Something is going wrong right now.** Run `agentshield stop`. Calls in flight that are waiting for review are refused. Calls already dispatched upstream cannot be recalled.
2. **Keep the evidence.** Copy `~/.agentshield/evidence/` somewhere read-only. Export and verify each affected stream.
3. **Review key compromise.** Stop the gateway. Run `agentshield init` with a new state directory. Treat approvals signed with the old key after the suspected compromise time as untrusted.
4. **Audit key compromise.** The same steps apply. Bundles signed before the compromise are trustworthy only up to a sequence anchored externally beforehand (`anchors.py`, `Keyring.revoke_compromised`).
5. **Resume.** Run `agentshield resume` only after the cause is understood. The gateway never resumes by itself.
