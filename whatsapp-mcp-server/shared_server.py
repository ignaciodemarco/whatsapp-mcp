"""Helpers for running the MCP server as a shared HTTP service (feature 006)."""

import functools
import logging

import anyio.to_thread

logger = logging.getLogger(__name__)


def remove_tools(mcp, names) -> list[str]:
    """Remove the named tools from the server. Returns unknown names, never raises."""
    unknown = []
    for name in names:
        try:
            mcp.remove_tool(name)
        except Exception:
            logger.warning("WHATSAPP_MCP_DISABLED_TOOLS: unknown tool %r ignored", name)
            unknown.append(name)
    return unknown


def offload_sync_tools(mcp) -> None:
    """Run every synchronous tool in a worker thread so it cannot block the event loop."""
    for tool in mcp._tool_manager.list_tools():
        if tool.is_async:
            continue

        def make(fn):
            async def wrapper(**kwargs):
                return await anyio.to_thread.run_sync(functools.partial(fn, **kwargs))

            return wrapper

        tool.fn = make(tool.fn)
        tool.is_async = True
