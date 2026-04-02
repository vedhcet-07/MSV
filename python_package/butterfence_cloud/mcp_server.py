"""
ButterFence MCP Server — exposes ButterFence security scanning as native MCP tools
for Claude Code, Claude Desktop, and any MCP-compatible AI assistant.

Usage (Claude Desktop config):

    {
      "mcpServers": {
        "butterfence": {
          "command": "python",
          "args": ["-m", "butterfence_cloud.mcp_server"],
          "env": {
            "BF_API_KEY": "your-api-key",
            "BF_BASE_URL": "https://your-butterfence-server.com"
          }
        }
      }
    }

Usage (Claude Code):

    claude mcp add butterfence python -m butterfence_cloud.mcp_server

Environment variables:
    BF_API_KEY    — ButterFence API key (for remote graph tools)
    BF_BASE_URL   — ButterFence server URL (default: http://localhost:8000)
    BF_MODE       — "local" (default) | "remote"
"""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# MCP helpers — graceful import
# ---------------------------------------------------------------------------

try:
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    from mcp import types as mcp_types

    _MCP_AVAILABLE = True
except ImportError:
    _MCP_AVAILABLE = False


# ---------------------------------------------------------------------------
# Tool implementations (pure functions — no MCP dependency)
# ---------------------------------------------------------------------------

def _tool_scan_code(file_path: str, content: str) -> dict[str, Any]:
    """Run ButterFence code scanner on raw string content."""
    try:
        from butterfence_cloud.engine import LocalEngine
        engine = LocalEngine()
        result = engine.scan_content(content, filename=file_path)
        return {
            "total": result.total,
            "critical_count": result.critical_count,
            "high_count": result.high_count,
            "passed": result.passed,
            "findings": [
                {
                    "severity": f.severity,
                    "title": f.title,
                    "resource": f.resource,
                    "fix": f.fix,
                    "file": f.file,
                    "line": f.line,
                    "detail": f.detail,
                }
                for f in result.findings
            ],
        }
    except ImportError:
        return {"error": "LocalEngine not available. Install with: pip install 'butterfence-cloud[engine]'"}
    except Exception as exc:
        return {"error": str(exc)}


def _tool_scan_iac(file_path: str, content: str) -> dict[str, Any]:
    """Run ButterFence IaC scanner on Terraform / CloudFormation content."""
    try:
        from butterfence_cloud.engine import LocalEngine
        engine = LocalEngine()
        result = engine.scan_content(content, filename=file_path, iac_only=True)
        return {
            "total": result.total,
            "critical_count": result.critical_count,
            "high_count": result.high_count,
            "passed": result.passed,
            "findings": [
                {
                    "severity": f.severity,
                    "title": f.title,
                    "resource": f.resource,
                    "fix": f.fix,
                    "file": f.file,
                    "line": f.line,
                    "detail": f.detail,
                }
                for f in result.findings
            ],
        }
    except ImportError:
        return {"error": "LocalEngine not available. Install with: pip install 'butterfence-cloud[engine]'"}
    except Exception as exc:
        return {"error": str(exc)}


def _tool_review_iam(policy_json: str) -> dict[str, Any]:
    """Review an IAM policy JSON for privilege escalation and wildcards."""
    try:
        policy = json.loads(policy_json)
    except json.JSONDecodeError as exc:
        return {"error": f"Invalid JSON: {exc}"}

    try:
        from butterfence_cloud.engine import LocalEngine
        engine = LocalEngine()
        result = engine.review_iam(policy)
        return {
            "total": result.total,
            "critical_count": result.critical_count,
            "high_count": result.high_count,
            "passed": result.passed,
            "findings": [
                {
                    "severity": f.severity,
                    "title": f.title,
                    "resource": f.resource,
                    "fix": f.fix,
                    "detail": f.detail,
                }
                for f in result.findings
            ],
        }
    except ImportError:
        return {"error": "LocalEngine not available. Install with: pip install 'butterfence-cloud[engine]'"}
    except Exception as exc:
        return {"error": str(exc)}


def _tool_graph_blast_radius(node_id: str) -> dict[str, Any]:
    """Query the ButterFence server for the blast radius of a vulnerable node."""
    base_url = os.environ.get("BF_BASE_URL", "http://localhost:8000").rstrip("/")
    api_key = os.environ.get("BF_API_KEY", "")
    try:
        import httpx
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        resp = httpx.post(
            f"{base_url}/api/graph/blast-radius",
            json={"node_id": node_id},
            headers=headers,
            timeout=30,
        )
        resp.raise_for_status()
        return resp.json()
    except ImportError:
        return {"error": "httpx required: pip install httpx"}
    except Exception as exc:
        return {"error": str(exc)}


def _tool_graph_simulate(node_id: str) -> dict[str, Any]:
    """Simulate an attacker path from a vulnerable node using the ButterFence server."""
    base_url = os.environ.get("BF_BASE_URL", "http://localhost:8000").rstrip("/")
    api_key = os.environ.get("BF_API_KEY", "")
    try:
        import httpx
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        resp = httpx.post(
            f"{base_url}/api/graph/simulate",
            json={"node_id": node_id},
            headers=headers,
            timeout=30,
        )
        resp.raise_for_status()
        return resp.json()
    except ImportError:
        return {"error": "httpx required: pip install httpx"}
    except Exception as exc:
        return {"error": str(exc)}


# ---------------------------------------------------------------------------
# MCP server definition
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "name": "scan_code",
        "description": (
            "Scan source code (Python, JavaScript, TypeScript, etc.) for security vulnerabilities "
            "using ButterFence's pattern-based engine. Returns findings with severity, title, file, "
            "line number, and suggested fix."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path/name of the file (used to determine language)",
                },
                "content": {
                    "type": "string",
                    "description": "Full source code content to scan",
                },
            },
            "required": ["file_path", "content"],
        },
    },
    {
        "name": "scan_iac",
        "description": (
            "Scan Infrastructure-as-Code files (Terraform .tf, CloudFormation .yaml/.json) "
            "for misconfigurations such as public S3 buckets, open security groups, unencrypted "
            "resources, and missing logging. Returns findings with severity and fix guidance."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Filename including extension (e.g. main.tf, template.yaml)",
                },
                "content": {
                    "type": "string",
                    "description": "Full IaC file content to scan",
                },
            },
            "required": ["file_path", "content"],
        },
    },
    {
        "name": "review_iam",
        "description": (
            "Review an AWS IAM policy JSON for privilege escalation paths, wildcard permissions "
            "(Action: '*'), missing conditions, and overly broad resource grants."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_json": {
                    "type": "string",
                    "description": "AWS IAM policy document as a JSON string",
                },
            },
            "required": ["policy_json"],
        },
    },
    {
        "name": "graph_blast_radius",
        "description": (
            "Query the ButterFence server for the security blast radius of a node. "
            "Returns lists of directly vulnerable (red), transitively affected (orange), "
            "and clean (green) nodes. Requires BF_BASE_URL and BF_API_KEY env vars."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {
                    "type": "string",
                    "description": "The node ID to calculate blast radius from",
                },
            },
            "required": ["node_id"],
        },
    },
    {
        "name": "graph_simulate",
        "description": (
            "Simulate an attacker's path through the dependency graph starting from a "
            "vulnerable node. Returns the attack path and an LLM-generated narrative. "
            "Requires BF_BASE_URL and BF_API_KEY env vars."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {
                    "type": "string",
                    "description": "The vulnerable node ID to simulate attack from",
                },
            },
            "required": ["node_id"],
        },
    },
]


def _dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Route a tool call to the correct implementation."""
    if name == "scan_code":
        return _tool_scan_code(args.get("file_path", ""), args.get("content", ""))
    elif name == "scan_iac":
        return _tool_scan_iac(args.get("file_path", ""), args.get("content", ""))
    elif name == "review_iam":
        return _tool_review_iam(args.get("policy_json", "{}"))
    elif name == "graph_blast_radius":
        return _tool_graph_blast_radius(args.get("node_id", ""))
    elif name == "graph_simulate":
        return _tool_graph_simulate(args.get("node_id", ""))
    else:
        return {"error": f"Unknown tool: {name}"}


# ---------------------------------------------------------------------------
# Main — start MCP server
# ---------------------------------------------------------------------------

def _run_with_mcp() -> None:
    """Start the MCP server using the official mcp library."""
    server = Server("butterfence")

    @server.list_tools()
    async def list_tools() -> list[mcp_types.Tool]:
        return [
            mcp_types.Tool(
                name=t["name"],
                description=t["description"],
                inputSchema=t["inputSchema"],
            )
            for t in TOOLS
        ]

    @server.call_tool()
    async def call_tool(
        name: str, arguments: dict[str, Any]
    ) -> list[mcp_types.TextContent]:
        result = _dispatch_tool(name, arguments)
        return [mcp_types.TextContent(type="text", text=json.dumps(result, indent=2))]

    import asyncio

    async def _main() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(
                read_stream,
                write_stream,
                server.create_initialization_options(),
            )

    asyncio.run(_main())


def _run_fallback() -> None:
    """
    Minimal JSON-RPC stdio loop if the `mcp` library is not installed.
    Supports initialize, tools/list, tools/call methods.
    """
    logger.warning(
        "mcp library not found — running in fallback JSON-RPC mode. "
        "Install with: pip install mcp"
    )

    def _respond(request_id: Any, result: Any) -> None:
        msg = json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result})
        sys.stdout.write(msg + "\n")
        sys.stdout.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue

        method = req.get("method", "")
        req_id = req.get("id")
        params = req.get("params", {})

        if method == "initialize":
            _respond(req_id, {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "butterfence", "version": "0.1.0"},
            })

        elif method == "tools/list":
            _respond(req_id, {"tools": TOOLS})

        elif method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments", {})
            result = _dispatch_tool(tool_name, tool_args)
            _respond(req_id, {
                "content": [{"type": "text", "text": json.dumps(result, indent=2)}]
            })

        elif method == "notifications/initialized":
            pass  # notification — no response needed

        else:
            _respond(req_id, {"error": {"code": -32601, "message": f"Method not found: {method}"}})


def main() -> None:
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    if _MCP_AVAILABLE:
        _run_with_mcp()
    else:
        _run_fallback()


if __name__ == "__main__":
    main()
