"""Tests for MCP transport selection."""

import sys
from pathlib import Path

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


class TestBuildHttpApp:
    """main.build_http_app(mcp, env, transport, platform): same-account wiring (feature 006, FR-023)."""

    @staticmethod
    def _server(calls=None):
        from mcp.server.fastmcp import FastMCP

        server = FastMCP("test")

        @server.tool()
        def ping() -> str:
            if calls is not None:
                calls.append("ping")
            return "pong-result"

        return server

    @pytest.mark.parametrize("transport", ["streamable-http", "sse"])
    def test_windows_wraps_in_middleware(self, transport):
        import main
        import same_account

        app = main.build_http_app(self._server(), {}, transport, "win32")
        assert isinstance(app, same_account.SameAccountMiddleware)
        assert app.log_path is None

    @pytest.mark.parametrize("transport", ["streamable-http", "sse"])
    def test_log_path_comes_from_env(self, transport, tmp_path):
        import main
        import same_account

        log = str(tmp_path / "shared.log")
        app = main.build_http_app(self._server(), {"WHATSAPP_MCP_LOG_FILE": log}, transport, "win32")
        assert isinstance(app, same_account.SameAccountMiddleware)
        assert app.log_path == log

    @pytest.mark.parametrize("transport", ["streamable-http", "sse"])
    def test_allow_other_accounts_returns_unwrapped_app(self, transport):
        import main
        import same_account

        app = main.build_http_app(self._server(), {"WHATSAPP_MCP_ALLOW_OTHER_ACCOUNTS": "true"}, transport, "win32")
        assert not isinstance(app, same_account.SameAccountMiddleware)

    @pytest.mark.parametrize("transport", ["streamable-http", "sse"])
    def test_non_windows_returns_unwrapped_app(self, transport):
        import main
        import same_account

        app = main.build_http_app(self._server(), {}, transport, "linux")
        assert not isinstance(app, same_account.SameAccountMiddleware)

    def test_allow_other_accounts_false_value_still_wraps(self):
        import main
        import same_account

        app = main.build_http_app(
            self._server(), {"WHATSAPP_MCP_ALLOW_OTHER_ACCOUNTS": "false"}, "streamable-http", "win32"
        )
        assert isinstance(app, same_account.SameAccountMiddleware)

    @staticmethod
    def _call_ping(client):
        return client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "ping", "arguments": {}},
            },
            headers={"Accept": "application/json, text/event-stream"},
        )

    def test_refused_tool_call_runs_no_tool(self, monkeypatch):
        from starlette.testclient import TestClient

        import main
        import same_account

        monkeypatch.setattr(same_account, "is_same_account", lambda client, server: (False, 4242))
        calls = []
        server = self._server(calls)
        main.configure_server(server, {"WHATSAPP_MCP_STATELESS_HTTP": "true"}, "streamable-http")
        app = main.build_http_app(server, {}, "streamable-http", "win32")
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            response = self._call_ping(client)
        assert response.status_code == 403
        assert response.text == "Forbidden"
        assert calls == []

    def test_allowed_tool_call_runs_the_tool(self, monkeypatch):
        from starlette.testclient import TestClient

        import main
        import same_account

        monkeypatch.setattr(same_account, "is_same_account", lambda client, server: (True, 4242))
        calls = []
        server = self._server(calls)
        main.configure_server(server, {"WHATSAPP_MCP_STATELESS_HTTP": "true"}, "streamable-http")
        app = main.build_http_app(server, {}, "streamable-http", "win32")
        with TestClient(app, base_url="http://127.0.0.1:8000") as client:
            response = self._call_ping(client)
        assert response.status_code == 200
        assert "pong-result" in response.text
        assert calls == ["ping"]


class TestUvicornDoesNotTrustForwardedHeaders:
    """FR-023 review fix 1: uvicorn's default proxy_headers=True would let a local caller rewrite the client
    address (host and port) with X-Forwarded-For, so the same-account check could look up another process's
    connection. The __main__ network path must call uvicorn.run(..., proxy_headers=False, ...)."""

    @staticmethod
    def _run_main_as_script(monkeypatch, transport):
        """Execute main.py as __main__ for a network transport with uvicorn.run, signal handlers and the .env
        loader replaced; returns the recorded uvicorn.run calls. No bridge, database or port is touched."""
        import runpy
        import signal
        import sys

        import uvicorn

        import local_env

        runs = []
        monkeypatch.setattr(uvicorn, "run", lambda *a, **k: runs.append((a, k)))
        monkeypatch.setattr(signal, "signal", lambda *a, **k: None)
        monkeypatch.setattr(local_env, "load_env_file", lambda *a, **k: None)
        for name in (
            "WHATSAPP_MCP_ALLOW_OTHER_ACCOUNTS",
            "WHATSAPP_MCP_DISABLED_TOOLS",
            "WHATSAPP_MCP_STATELESS_HTTP",
            "WHATSAPP_MCP_LOG_FILE",
            "WHATSAPP_MCP_HOST",
        ):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("WHATSAPP_MCP_TRANSPORT", transport)
        monkeypatch.setenv("WHATSAPP_MCP_PORT", "9914")
        monkeypatch.setattr(sys, "argv", ["main.py"])
        main_path = str(Path(__file__).resolve().parent.parent / "main.py")
        monkeypatch.syspath_prepend(str(Path(main_path).parent))
        runpy.run_path(main_path, run_name="__main__")
        return runs

    @pytest.mark.parametrize("transport", ["streamable-http", "sse"])
    def test_main_runs_uvicorn_with_proxy_headers_off(self, monkeypatch, transport):
        import same_account

        runs = self._run_main_as_script(monkeypatch, transport)
        assert len(runs) == 1
        args, kwargs = runs[0]
        assert isinstance(args[0] if args else kwargs.get("app"), same_account.SameAccountMiddleware)
        assert kwargs.get("port") == 9914
        assert kwargs.get("proxy_headers") is False

    @pytest.mark.skipif(sys.platform != "win32", reason="the same-account check is Windows only")
    @pytest.mark.parametrize("transport", ["streamable-http", "sse"])
    def test_real_peer_is_checked_and_forwarded_requests_are_refused(self, monkeypatch, tmp_path, transport):
        """Served with the arguments __main__ passes to uvicorn.run: (a) a plain request reaches the check with its
        real TCP peer and is answered; (b) the same request carrying X-Forwarded-For (naming another live loopback
        connection) is refused 403 before the check runs and before the app runs."""
        import http.client
        import socket
        import threading
        import time

        import uvicorn

        import same_account

        ((args, kwargs),) = self._run_main_as_script(monkeypatch, transport)
        app = args[0] if args else kwargs["app"]
        monkeypatch.setattr(app, "log_path", str(tmp_path / "refusals.log"))
        inner_calls = []
        inner = app.app

        async def spy_inner(scope, receive, send):
            inner_calls.append(scope["type"])
            await inner(scope, receive, send)

        monkeypatch.setattr(app, "app", spy_inner)
        config = {k: v for k, v in kwargs.items() if k not in ("host", "port")}

        seen = []
        real_check = same_account.is_same_account

        def recording_check(client, server):
            seen.append(client)
            return real_check(client, server)

        monkeypatch.setattr(same_account, "is_same_account", recording_check)

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, lifespan="off", **config))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        try:
            deadline = time.time() + 15
            while not server.started and time.time() < deadline:
                time.sleep(0.05)
            assert server.started, "uvicorn did not start"
            with socket.socket() as listener:  # some other, unrelated loopback connection
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                other = socket.create_connection(listener.getsockname())
                try:
                    other_port = other.getsockname()[1]

                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    try:
                        conn.request("GET", "/no-such-path")
                        real_port = conn.sock.getsockname()[1]
                        plain = conn.getresponse()
                        plain_status = plain.status
                        plain.read()
                    finally:
                        conn.close()
                    assert plain_status == 404  # answered: it reached the app (no such route)
                    assert seen == [("127.0.0.1", real_port)], (
                        f"check was given {seen}, the real peer is 127.0.0.1:{real_port}"
                    )
                    assert inner_calls == ["http"]
                    assert real_port != other_port

                    seen.clear()
                    inner_calls.clear()
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    try:
                        conn.request("GET", "/no-such-path", headers={"X-Forwarded-For": f"127.0.0.1:{other_port}"})
                        forwarded = conn.getresponse()
                        forwarded_status, forwarded_body = forwarded.status, forwarded.read()
                    finally:
                        conn.close()
                finally:
                    other.close()
        finally:
            server.should_exit = True
            thread.join(timeout=15)

        assert forwarded_status == 403
        assert forwarded_body == b"Forbidden"
        assert seen == []  # the check was not called
        assert inner_calls == []  # the app was not called
