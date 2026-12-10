"""Tiny real MCP server used as the gateway's upstream in tests (official MCP Python SDK).

State lives in the file named by NOTES_FILE so a test can see whether a call actually ran.
"""

import json
import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

STORE = Path(os.environ["NOTES_FILE"])
app = FastMCP("notes")


def _load():
    return json.loads(STORE.read_text()) if STORE.exists() else {}


@app.tool()
def read_note(key: str) -> str:
    return _load().get(key, "")


@app.tool()
def write_note(key: str, value: str) -> str:
    data = _load()
    data[key] = value
    STORE.write_text(json.dumps(data))
    return "ok"


@app.tool()
def delete_all() -> str:
    STORE.write_text("{}")
    return "deleted"


@app.tool()
def fail() -> str:
    raise ValueError("upstream failure")


if __name__ == "__main__":
    app.run()
