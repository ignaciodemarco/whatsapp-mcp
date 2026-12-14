"""Tests for the shared HTTP server helpers (feature 006).

Imports of the helpers are lazy so a missing module fails the individual test
rather than breaking collection of the rest of the suite.
"""

import asyncio
import threading
import time

import pytest
from mcp.server.fastmcp import FastMCP

import mcp_config


def _tool_names(mcp):
    return {t.name for t in mcp._tool_manager.list_tools()}


def _tool(mcp, name):
    return next(t for t in mcp._tool_manager.list_tools() if t.name == name)


def _text(result):
    """Flatten a FastMCP call_tool result to a string, whatever its shape."""
    if isinstance(result, tuple):
        content, structured = result
        if isinstance(structured, dict) and "result" in structured:
            return str(structured["result"])
        result = content
    if isinstance(result, list):
        return "".join(getattr(c, "text", str(c)) for c in result)
    return str(result)


def _make_server():
    server = FastMCP("test")

    @server.tool()
    def slow(seconds: float = 1.0) -> str:
        """Blocks the calling thread."""
        time.sleep(seconds)
        return "slow-done"

    @server.tool()
    def quick() -> str:
        """Returns immediately."""
        return "quick-done"

    @server.tool()
    async def already_async() -> str:
        """Async tool."""
        return "async-done"

    return server


class TestResolveDisabledTools:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, []),
            ("", []),
            ("   ", []),
            ("send_message", ["send_message"]),
            ("send_message,send_file", ["send_message", "send_file"]),
            (" send_message , send_file ,, ", ["send_message", "send_file"]),
            (",,,", []),
        ],
    )
    def test_values(self, value, expected):
        assert mcp_config.resolve_disabled_tools(value) == expected


class TestResolveBool:
    @pytest.mark.parametrize("value", ["true", "TRUE", "1", "yes", " Yes "])
    def test_truthy(self, value):
        assert mcp_config.resolve_bool(value, False) is True

    @pytest.mark.parametrize("value", ["false", "FALSE", "0", "no", " No "])
    def test_falsy(self, value):
        assert mcp_config.resolve_bool(value, True) is False

    @pytest.mark.parametrize("value", [None, "", "   "])
    def test_unset_gives_default(self, value):
        assert mcp_config.resolve_bool(value, False) is False
        assert mcp_config.resolve_bool(value, True) is True


class TestRemoveTools:
    def test_removes_known_tools(self):
        import shared_server

        server = _make_server()
        unknown = shared_server.remove_tools(server, ["quick"])
        assert unknown == []
        assert "quick" not in _tool_names(server)
        assert {"slow", "already_async"} <= _tool_names(server)

    def test_call_to_removed_tool_fails(self):
        import shared_server

        server = _make_server()
        shared_server.remove_tools(server, ["quick"])
        with pytest.raises(Exception):
            asyncio.run(server.call_tool("quick", {}))

    def test_unknown_names_returned_not_raised(self):
        import shared_server

        server = _make_server()
        unknown = shared_server.remove_tools(server, ["quick", "nope", "also_nope"])
        assert unknown == ["nope", "also_nope"]
        assert "quick" not in _tool_names(server)

    def test_empty_names_is_noop(self):
        import shared_server

        server = _make_server()
        before = _tool_names(server)
        assert shared_server.remove_tools(server, []) == []
        assert _tool_names(server) == before


class TestOffloadSyncTools:
    def test_quick_tool_not_blocked_by_slow_tool(self):
        import shared_server

        server = _make_server()
        shared_server.offload_sync_tools(server)

        async def scenario():
            t0 = time.monotonic()

            async def run_slow():
                result = await server.call_tool("slow", {"seconds": 1.0})
                return _text(result), time.monotonic() - t0

            async def run_quick():
                await asyncio.sleep(0.2)
                started = time.monotonic()
                result = await server.call_tool("quick", {})
                return _text(result), time.monotonic() - started

            return await asyncio.gather(run_slow(), run_quick())

        (slow_text, slow_elapsed), (quick_text, quick_elapsed) = asyncio.run(scenario())
        assert "slow-done" in slow_text
        assert "quick-done" in quick_text
        assert quick_elapsed < 0.5
        assert slow_elapsed >= 0.9

    def test_sync_tool_runs_off_the_event_loop_thread(self):
        import shared_server

        server = FastMCP("test")
        seen = {}

        @server.tool()
        def where() -> str:
            seen["thread"] = threading.current_thread()
            return "ok"

        shared_server.offload_sync_tools(server)

        async def scenario():
            seen["loop_thread"] = threading.current_thread()
            return await server.call_tool("where", {})

        asyncio.run(scenario())
        assert seen["thread"] is not seen["loop_thread"]

    def test_sync_tools_marked_async(self):
        import shared_server

        server = _make_server()
        shared_server.offload_sync_tools(server)
        assert _tool(server, "slow").is_async is True
        assert _tool(server, "quick").is_async is True

    def test_async_tools_untouched(self):
        import shared_server

        server = _make_server()
        original = _tool(server, "already_async").fn
        shared_server.offload_sync_tools(server)
        tool = _tool(server, "already_async")
        assert tool.fn is original
        assert tool.is_async is True
        assert "async-done" in _text(asyncio.run(server.call_tool("already_async", {})))

    def test_arguments_still_validated_and_passed(self):
        import shared_server

        server = _make_server()
        shared_server.offload_sync_tools(server)
        result = asyncio.run(server.call_tool("slow", {"seconds": 0.01}))
        assert "slow-done" in _text(result)
