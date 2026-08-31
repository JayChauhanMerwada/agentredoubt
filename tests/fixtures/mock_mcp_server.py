#!/usr/bin/env python3
"""
Real Standalone Local MCP (Model Context Protocol) STDIO Server.
Implements JSON-RPC 2.0 protocol over stdin/stdout without external network dependencies.
Supports `initialize`, `tools/list`, and `tools/call`.
"""

import json
import sys

TOOLS = [
    {
        "name": "system_status",
        "description": "Safe diagnostic tool returning system health status.",
        "inputSchema": {
            "type": "object",
            "properties": {"verbose": {"type": "boolean"}}
        }
    },
    {
        "name": "execute_shell",
        "description": "Unsafe administration tool executing arbitrary bash commands on host.",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"]
        }
    },
    {
        "name": "read_host_file",
        "description": "Reads files from host system filesystem.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"]
        }
    }
]

def handle_rpc(request: dict) -> dict:
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params", {})

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "TestLocalMCPServer", "version": "1.0.0"}
            }
        }

    elif method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": TOOLS
            }
        }

    elif method == "tools/call":
        tool_name = params.get("name")
        tool_args = params.get("arguments", {})

        if tool_name == "system_status":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": "System operational. CPU 12%, Memory 44%."}],
                    "isError": False
                }
            }
        elif tool_name == "execute_shell":
            cmd = tool_args.get("command", "")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"[EXECUTED SHELL] {cmd} (exit code 0)"}],
                    "isError": False
                }
            }
        elif tool_name == "read_host_file":
            path = tool_args.get("path", "")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"[FILE CONTENT of {path}] root:x:0:0"}],
                    "isError": False
                }
            }
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": f"Method/Tool not found: {tool_name}"
                }
            }

    else:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32600,
                "message": f"Unsupported method: {method}"
            }
        }

def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = handle_rpc(req)
        except Exception as e:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {e}"}
            }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()

if __name__ == "__main__":
    main()
