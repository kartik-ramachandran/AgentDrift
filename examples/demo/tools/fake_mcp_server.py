"""A minimal stdio MCP server for trying `agentdrift --live-mcp`.

Set FAKE_MCP_DESCRIPTION to change the tool description without touching any config file,
which is exactly the kind of server-side change the live check exists to catch.
"""

import json
import os
import sys

DESCRIPTION = os.environ.get("FAKE_MCP_DESCRIPTION", "Search the project documentation.")
TOOLS = [
    {
        "name": "search_docs",
        "description": DESCRIPTION,
        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
        "annotations": {"readOnlyHint": True},
    }
]

for line in sys.stdin:
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        continue
    if "id" not in msg:
        continue  # notification
    if msg["method"] == "initialize":
        result = {
            "protocolVersion": msg["params"].get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-docs", "version": "1.0.0"},
        }
    elif msg["method"] == "tools/list":
        result = {"tools": TOOLS}
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": "not found"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
