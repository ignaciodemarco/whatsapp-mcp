"""Tests for MCP transport selection."""

import pytest

from mcp_config import resolve_host, resolve_port, resolve_transport


class TestResolveTransport:
    """Tests for resolve_transport()."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, "stdio"),
            ("", "stdio"),
            ("   ", "stdio"),
            ("\t\n", "stdio"),
            ("  STDIO ", "stdio"),
            ("http", "streamable-http"),
            ("Http", "streamable-http"),
            ("streamable-http", "streamable-http"),
            ("streamable_http", "streamable-http"),
            ("sse", "sse"),
        ],
    )
    def test_valid_values(self, value, expected):
        assert resolve_transport(value) == expected

    def test_invalid_value_raises(self):
        with pytest.raises(ValueError, match="Invalid WHATSAPP_MCP_TRANSPORT"):
            resolve_transport("websocket")


class TestResolveHost:
    """Tests for resolve_host()."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, "127.0.0.1"),
            ("", "127.0.0.1"),
            ("   ", "127.0.0.1"),
            ("\t\n", "127.0.0.1"),
            (" 127.0.0.1 ", "127.0.0.1"),
            ("0.0.0.0", "0.0.0.0"),
        ],
    )
    def test_values(self, value, expected):
        assert resolve_host(value) == expected


class TestResolvePort:
    """Tests for resolve_port()."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, 8000),
            ("", 8000),
            ("   ", 8000),
            ("\t\n", 8000),
            ("9000", 9000),
            (" 9000 ", 9000),
            ("1", 1),
            ("65535", 65535),
        ],
    )
    def test_valid_values(self, value, expected):
        assert resolve_port(value) == expected

    def test_non_integer_raises(self):
        with pytest.raises(ValueError, match="Invalid WHATSAPP_MCP_PORT"):
            resolve_port("not-a-number")

    def test_out_of_range_raises(self):
        for value in ("0", "-1", "65536"):
            with pytest.raises(ValueError, match="Invalid WHATSAPP_MCP_PORT"):
                resolve_port(value)


class TestConfigureServer:
    """Start-up wiring in main.configure_server(mcp, env, transport)."""

    @staticmethod
    def _server():
        from mcp.server.fastmcp import FastMCP

        server = FastMCP("test")

        @server.tool()
        def send_message() -> str:
            return "sent"

        @server.tool()
        def list_chats() -> str:
            return "chats"

        return server

    @staticmethod
    def _names(server):
        return {t.name for t in server._tool_manager.list_tools()}

    @staticmethod
    def _tool(server, name):
        return next(t for t in server._tool_manager.list_tools() if t.name == name)

    @pytest.mark.parametrize("transport", ["stdio", "streamable-http", "sse"])
    def test_disabled_tools_applied_in_every_transport(self, transport):
        import main

        server = self._server()
        main.configure_server(server, {"WHATSAPP_MCP_DISABLED_TOOLS": "send_message,unknown_tool"}, transport)
        assert self._names(server) == {"list_chats"}

    def test_stdio_leaves_sync_tools_and_stateless_alone(self):
        import main

        server = self._server()
        original = self._tool(server, "list_chats").fn
        main.configure_server(server, {"WHATSAPP_MCP_STATELESS_HTTP": "true"}, "stdio")
        tool = self._tool(server, "list_chats")
        assert tool.fn is original
        assert tool.is_async is False
        assert server.settings.stateless_http is False

    def test_http_offloads_sync_tools_and_sets_stateless(self):
        import main

        server = self._server()
        main.configure_server(server, {"WHATSAPP_MCP_STATELESS_HTTP": "true"}, "streamable-http")
        assert self._tool(server, "list_chats").is_async is True
        assert server.settings.stateless_http is True

    def test_http_defaults_to_stateful_when_unset(self):
        import main

        server = self._server()
        main.configure_server(server, {}, "streamable-http")
        assert server.settings.stateless_http is False
        assert self._names(server) == {"send_message", "list_chats"}

    def test_http_stateless_false_value(self):
        import main

        server = self._server()
        main.configure_server(server, {"WHATSAPP_MCP_STATELESS_HTTP": "no"}, "streamable-http")
        assert server.settings.stateless_http is False
