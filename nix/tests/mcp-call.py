"""Calls one of Elytra's tools and prints the HTTP status and the result.

Usage: mcp-call TOOL ARGUMENTS_JSON, with the token in ELYTRA_TOKEN if any.
"""

import json
import os
import sys
import urllib.error
import urllib.request

URL = "http://127.0.0.1:7357/mcp"
VERSION = "2025-11-25"


def call(tool, arguments):
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": VERSION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": tool,
    }
    token = os.environ.get("ELYTRA_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        URL, data=json.dumps(body).encode(), headers=headers
    )
    try:
        with urllib.request.urlopen(request, timeout=600) as response:
            kind = response.headers.get("Content-Type", "")
            text = response.read().decode()
    except urllib.error.HTTPError as error:
        return {"status": error.code}
    if kind.startswith("text/event-stream"):
        messages = [
            json.loads(line[len("data:"):])
            for line in text.splitlines()
            if line.startswith("data:") and line[len("data:"):].strip()
        ]
        message = [m for m in messages if m.get("id") == 1][-1]
    else:
        message = json.loads(text)
    return {"status": 200, "result": message["result"]}


if __name__ == "__main__":
    print(json.dumps(call(sys.argv[1], json.loads(sys.argv[2]))))
