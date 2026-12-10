"""``agentshield`` command-line interface.

    agentshield init        --state DIR                 create state dir and encrypted gateway keys
    agentshield gateway     --state DIR --policy P -- UPSTREAM_CMD...   run the MCP gateway (stdio)
    agentshield pending     --state DIR                 list calls waiting for a human
    agentshield approve     --state DIR REQUEST_ID --reviewer NAME
    agentshield deny        --state DIR REQUEST_ID --reviewer NAME [--reason TEXT]
    agentshield stop        --state DIR [--reason TEXT] emergency stop: refuse every call
    agentshield resume      --state DIR
    agentshield status      --state DIR
    agentshield export      --state DIR STREAM_ID [-o FILE]
    agentshield verify      --state DIR BUNDLE          verify an exported bundle offline
    agentshield check-policy POLICY
    agentshield install-claude-code   --state DIR --policy P --name NAME [--project DIR] -- UPSTREAM_CMD...
    agentshield uninstall-claude-code --name NAME [--project DIR]

The key passphrase comes from AGENTSHIELD_KEY_PASSPHRASE_FILE (a 0600 file) or
AGENTSHIELD_KEY_PASSPHRASE. It is never printed, logged or written into configuration.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import stat
import sys
from pathlib import Path

from .gateway.governor import (
    REVIEW_KEY_ID, ApprovalQueue, GatewayError, GatewayPolicy, StateDir, export_stream,
)

MARKER = "agentshield-managed"


def _passphrase(*, confirm: bool = False) -> bytes:
    file = os.environ.get("AGENTSHIELD_KEY_PASSPHRASE_FILE")
    if file:
        path = Path(file)
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise GatewayError("passphrase file must be a regular file owned by you with mode 0600")
        return path.read_bytes().strip()
    value = os.environ.get("AGENTSHIELD_KEY_PASSPHRASE")
    if value:
        return value.encode()
    if not sys.stdin.isatty():
        raise GatewayError("set AGENTSHIELD_KEY_PASSPHRASE_FILE (preferred) or AGENTSHIELD_KEY_PASSPHRASE")
    first = getpass.getpass("Key passphrase (min 16 chars): ").encode()
    if confirm and getpass.getpass("Repeat: ").encode() != first:
        raise GatewayError("passphrases differ")
    return first


def _split_upstream(argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        i = argv.index("--")
        return argv[:i], argv[i + 1:]
    return argv, []


def _mcp_json(project: Path) -> tuple[Path, dict]:
    path = project / ".mcp.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if not isinstance(data, dict):
        raise GatewayError(".mcp.json is not a JSON object")
    data.setdefault("mcpServers", {})
    return path, data


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    argv, upstream = _split_upstream(argv)
    parser = argparse.ArgumentParser(prog="agentshield", description="AgentShield gateway and tools")
    sub = parser.add_subparsers(dest="command", required=True)

    def with_state(p):
        p.add_argument("--state", required=True, type=Path)
        return p

    with_state(sub.add_parser("init"))
    g = with_state(sub.add_parser("gateway"))
    g.add_argument("--policy", required=True, type=Path)
    with_state(sub.add_parser("pending"))
    a = with_state(sub.add_parser("approve"))
    a.add_argument("request_id")
    a.add_argument("--reviewer", required=True)
    d = with_state(sub.add_parser("deny"))
    d.add_argument("request_id")
    d.add_argument("--reviewer", required=True)
    d.add_argument("--reason", default="denied by reviewer")
    s = with_state(sub.add_parser("stop"))
    s.add_argument("--reason", default="operator emergency stop")
    with_state(sub.add_parser("resume"))
    with_state(sub.add_parser("status"))
    e = with_state(sub.add_parser("export"))
    e.add_argument("stream_id")
    e.add_argument("-o", "--output", type=Path)
    v = with_state(sub.add_parser("verify"))
    v.add_argument("bundle", type=Path)
    c = sub.add_parser("check-policy")
    c.add_argument("policy", type=Path)
    i = with_state(sub.add_parser("install-claude-code"))
    i.add_argument("--policy", required=True, type=Path)
    i.add_argument("--name", required=True)
    i.add_argument("--project", type=Path, default=Path.cwd())
    i.add_argument("--passphrase-file", type=Path, required=True,
                   help="0600 file holding the key passphrase; referenced by path, never copied")
    u = sub.add_parser("uninstall-claude-code")
    u.add_argument("--name", required=True)
    u.add_argument("--project", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)

    try:
        if args.command == "check-policy":
            policy = GatewayPolicy.load(args.policy)
            print(json.dumps({"valid": True, "tools": sorted(policy.tools),
                              "unknown_capabilities_routed_to_review": policy.unknown_capabilities()}, indent=2))
            return 0
        if args.command == "uninstall-claude-code":
            path, data = _mcp_json(args.project)
            entry = data["mcpServers"].get(args.name)
            if not entry or entry.get("env", {}).get("AGENTSHIELD_MANAGED") != MARKER:
                raise GatewayError("no AgentShield-managed server with that name in .mcp.json")
            original = entry.get("env", {}).get("AGENTSHIELD_ORIGINAL")
            if original:
                data["mcpServers"][args.name] = json.loads(original)
            else:
                del data["mcpServers"][args.name]
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            print(f"removed gateway from {args.name}; original entry restored" if original
                  else f"removed {args.name}")
            return 0

        state = StateDir(args.state)
        if args.command == "init":
            if state.public_keys_file.exists():
                raise GatewayError("state already initialised; keys are never overwritten")
            public = state.init_keys(_passphrase(confirm=True))
            print(json.dumps({"state": str(state.root), "public_keys": public}, indent=2))
            return 0
        if args.command == "gateway":
            if not upstream:
                raise GatewayError("give the upstream MCP server command after --")
            from .gateway.mcp_proxy import main_async
            main_async(GatewayPolicy.load(args.policy), state, _passphrase(), upstream)
            return 0
        queue = ApprovalQueue(state)
        if args.command == "pending":
            for item in queue.list_pending():
                print(json.dumps({k: item[k] for k in ("request_id", "tool", "capabilities", "reason",
                                                       "arguments_preview", "expires_at_utc")}, indent=2))
            return 0
        if args.command == "approve":
            from .platform.review import ReviewSigner
            raw = state.key_store(_passphrase()).load(REVIEW_KEY_ID).reveal()
            approval = queue.approve(args.request_id, reviewer=args.reviewer,
                                     signer=ReviewSigner({REVIEW_KEY_ID: raw}, active_key_id=REVIEW_KEY_ID))
            print(f"approved {args.request_id} (approval {approval['approval_id']}, single use)")
            return 0
        if args.command == "deny":
            queue.deny(args.request_id, reviewer=args.reviewer, reason=args.reason)
            print(f"denied {args.request_id}")
            return 0
        if args.command == "stop":
            state.stop(args.reason)
            print("EMERGENCY STOP active: every governed call is refused until `agentshield resume`")
            return 0
        if args.command == "resume":
            print("resumed" if state.resume() else "no stop was active")
            return 0
        if args.command == "status":
            streams = sorted(p.stem for p in state.evidence.glob("*.jsonl") if not p.stem.endswith(".approvals"))
            print(json.dumps({"emergency_stop": state.stopped(), "pending": len(queue.list_pending()),
                              "streams": streams}, indent=2))
            return 0
        if args.command == "export":
            text = export_stream(state, args.stream_id)
            if args.output:
                args.output.write_text(text, encoding="utf-8")
            else:
                print(text)
            return 0
        if args.command == "verify":
            from .platform.receipts import load_bundle, verify_bundle
            keys = state.public_keys()
            result = verify_bundle(load_bundle(args.bundle.read_text(encoding="utf-8")),
                                   {k: v for k, v in keys.items() if k != REVIEW_KEY_ID},
                                   review_public_keys={REVIEW_KEY_ID: keys[REVIEW_KEY_ID]})
            print(json.dumps({"valid": result.valid, "status": result.status.value,
                              "verified_records": result.verified_count}, indent=2))
            return 0 if result.valid else 1
        if args.command == "install-claude-code":
            GatewayPolicy.load(args.policy)
            if not upstream:
                raise GatewayError("give the upstream MCP server command after --")
            pf = args.passphrase_file.resolve()
            st = pf.lstat()
            if st.st_mode & 0o077:
                raise GatewayError("passphrase file must be mode 0600")
            path, data = _mcp_json(args.project)
            previous = data["mcpServers"].get(args.name)
            if previous and previous.get("env", {}).get("AGENTSHIELD_MANAGED") == MARKER:
                raise GatewayError("already wrapped by AgentShield")
            exe = shutil.which("agentshield") or sys.executable
            prefix = [] if exe.endswith("agentshield") else ["-m", "agentshield.cli"]
            env = {"AGENTSHIELD_MANAGED": MARKER, "AGENTSHIELD_KEY_PASSPHRASE_FILE": str(pf)}
            if previous:
                env["AGENTSHIELD_ORIGINAL"] = json.dumps(previous)
            data["mcpServers"][args.name] = {
                "command": exe,
                "args": prefix + ["gateway", "--state", str(state.root.resolve()),
                                  "--policy", str(args.policy.resolve()), "--"] + upstream,
                "env": env}
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            print(f"{args.name} now runs through the AgentShield gateway ({path}). "
                  "This governs only that server's tools, not Claude Code's built-in tools.")
            return 0
    except (GatewayError, OSError, ValueError, KeyError) as exc:
        from .platform.keys import redact
        print(f"agentshield: {redact(str(exc))}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
