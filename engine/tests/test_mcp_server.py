"""Integration tests for the engine MCP server. @req REQ-013 @req REQ-023"""

from __future__ import annotations

import json

import anyio
from app.api.mcp import MCP_SERVER_INSTRUCTIONS, build_mcp_server
from app.api.v1.service import DefaultEngineApiService
from mcp.shared.memory import create_connected_server_and_client_session
from mcp.types import TextContent
from pydantic import AnyUrl

_SENSITIVE_CANARY = "AKIAIOSFODNN7CANARY99"


def test_mcp_server_instructions_tools_resources_and_egress() -> None:
    """Verify MCP client session, read-only tools, resources, no-snippet egress, and audit log."""

    async def _run() -> None:
        service = DefaultEngineApiService(mode="local")
        mcp, audit_sink = build_mcp_server(service=service, repository_label="internal")

        async with create_connected_server_and_client_session(mcp._mcp_server) as client:
            init = await client.initialize()
            assert init.instructions is not None
            assert "CTRL-SEC-001" in init.instructions
            assert init.instructions == MCP_SERVER_INSTRUCTIONS

            tools_res = await client.list_tools()
            tool_names = {t.name for t in tools_res.tools}
            assert tool_names == {
                "sdlc_check_file",
                "sdlc_get_gate_status",
                "sdlc_trace_requirement",
                "sdlc_find_requirement",
                "sdlc_explain_control",
            }

            # Call sdlc_check_file on a non-sensitive path with a secret canary in content:
            # egress gate allows minimal findings and strips any source snippet.
            check_res = await client.call_tool(
                "sdlc_check_file",
                {
                    "path": "src/app.py",
                    "content": f'aws_key = "{_SENSITIVE_CANARY}"\n',
                },
            )
            text_blocks = [b.text for b in check_res.content if isinstance(b, TextContent)]
            joined = "\n".join(text_blocks)
            assert _SENSITIVE_CANARY not in joined
            parsed = json.loads(joined)
            assert parsed["egress_allowed"] is True
            assert parsed["untrusted_repo_text"] is True
            assert parsed["data"]["findings"][0]["control_id"] == "CTRL-SEC-001"

            # Sensitive path (src/secrets.py) is blocked fail-closed by egress gate
            blocked_res = await client.call_tool(
                "sdlc_check_file",
                {
                    "path": "src/secrets.py",
                    "content": f'aws_key = "{_SENSITIVE_CANARY}"\n',
                },
            )
            blocked_text = "\n".join(
                b.text for b in blocked_res.content if isinstance(b, TextContent)
            )
            assert _SENSITIVE_CANARY not in blocked_text
            assert json.loads(blocked_text)["egress_allowed"] is False

            # Call remaining read-only tools
            for tool_name, args in (
                ("sdlc_get_gate_status", {"ref": "main"}),
                ("sdlc_trace_requirement", {"req_id": "REQ-001"}),
                ("sdlc_find_requirement", {"query": "REQ"}),
                ("sdlc_explain_control", {"control_id": "CTRL-SEC-001"}),
            ):
                res = await client.call_tool(tool_name, args)
                body = "\n".join(b.text for b in res.content if isinstance(b, TextContent))
                assert _SENSITIVE_CANARY not in body

            # Read MCP resources
            for uri in ("sdlc://catalog/controls", "sdlc://requirements"):
                res_read = await client.read_resource(AnyUrl(uri))
                content_text = "".join(
                    getattr(c, "text", "") for c in res_read.contents
                )
                assert _SENSITIVE_CANARY not in content_text
                assert json.loads(content_text)["egress_allowed"] is True

            # Every tool + resource call logged an egress audit entry
            assert len(audit_sink.entries) == 8
            assert all(e.consumer == "third_party_agent" for e in audit_sink.entries)

    anyio.run(_run)


def test_mcp_streamable_http_app_is_available() -> None:
    """Verify FastMCP streamable HTTP ASGI app can be built for remote/HTTP transport."""
    mcp, _ = build_mcp_server()
    http_app = mcp.streamable_http_app()
    assert http_app is not None
