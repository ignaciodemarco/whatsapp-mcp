"""Tests for same_account (feature 006, FR-023).

This file is copied unchanged into the other shared servers, so it imports
nothing from the fork except the same_account module.
"""

import http.client
import os
import re
import socket
import subprocess
import sys
import threading
import time

import pytest

import same_account

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="uses Windows TCP table and token APIs")

FOREIGN_SID = "S-1-5-21-1-2-3-1007"
REFUSAL_LINE = r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d same-account: refused pid=%s$"

CHILD_CODE = (
    "import os, socket, sys\n"
    "s = socket.create_connection(('127.0.0.1', int(sys.argv[1])))\n"
    "print(os.getpid(), flush=True)\n"
    "sys.stdin.read()\n"
    "s.close()\n"
)


@pytest.fixture
def child_connection():
    """A loopback connection whose client end lives in a child process (same account)."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    proc = subprocess.Popen(
        [sys.executable, "-c", CHILD_CODE, str(port)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    listener.settimeout(20)
    conn, _ = listener.accept()
    child_pid = int(proc.stdout.readline())
    info = {
        "client": conn.getpeername(),
        "server": conn.getsockname(),
        "child_pid": child_pid,
        "conn": conn,
        "proc": proc,
    }
    try:
        yield info
    finally:
        conn.close()
        listener.close()
        if proc.poll() is None:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass


@windows_only
class TestRealConnection:
    def test_caller_pid_is_the_child_not_this_process(self, child_connection):
        pid = same_account.caller_pid(child_connection["client"], child_connection["server"])
        assert pid == child_connection["child_pid"]
        assert pid != os.getpid()

    def test_is_same_account_true_with_child_pid(self, child_connection):
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (True, child_connection["child_pid"])

    def test_after_client_closes_nothing_matches(self, child_connection):
        client, server = child_connection["client"], child_connection["server"]
        child_connection["proc"].stdin.close()
        child_connection["proc"].wait(timeout=20)
        child_connection["conn"].close()
        deadline = time.time() + 10
        while time.time() < deadline and same_account.caller_pid(client, server) is not None:
            time.sleep(0.1)
        assert same_account.caller_pid(client, server) is None
        assert same_account.is_same_account(client, server) == (False, None)


@windows_only
class TestIsSameAccountFailures:
    @pytest.mark.parametrize(
        "client",
        [None, "127.0.0.1:5000", ("127.0.0.1",), ("::1", 5000, 0, 0), ("not-an-ip", 5000), (1, 2), ("127.0.0.1", "80")],
    )
    def test_bad_client_is_false_and_never_raises(self, client):
        result = same_account.is_same_account(client, ("127.0.0.1", 8000))
        assert result[0] is False

    @pytest.mark.parametrize(
        "server",
        [None, "127.0.0.1:5000", ("127.0.0.1",), ("::1", 5000, 0, 0), ("not-an-ip", 5000), (1, 2), ("127.0.0.1", "80")],
    )
    def test_bad_server_is_false_and_never_raises(self, server):
        result = same_account.is_same_account(("127.0.0.1", 5000), server)
        assert result[0] is False

    def test_unmatched_pair_is_false_without_pid(self):
        assert same_account.is_same_account(("127.0.0.1", 1), ("127.0.0.1", 2)) == (False, None)

    def test_sid_lookup_error_is_false_with_pid(self, child_connection, monkeypatch):
        def boom(pid):
            raise OSError("denied")

        monkeypatch.setattr(same_account, "process_user_sid", boom)
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (False, child_connection["child_pid"])

    def test_foreign_sid_is_false_with_pid(self, child_connection, monkeypatch):
        monkeypatch.setattr(same_account, "process_user_sid", lambda pid: FOREIGN_SID)
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (False, child_connection["child_pid"])


@windows_only
class TestSidAndTokenRights:
    def test_own_user_sid_matches_process_user_sid(self):
        sid = same_account.own_user_sid()
        assert sid == same_account.process_user_sid(os.getpid())
        assert sid.startswith("S-1-")

    def test_process_user_sid_raises_oserror_for_bad_pid(self):
        with pytest.raises(OSError):
            same_account.process_user_sid(0x7FFFFFF0)

    def test_process_token_rights_of_this_process(self):
        restricted, app_container, rid = same_account.process_token_rights(os.getpid())
        assert restricted is False
        assert app_container is False
        assert isinstance(rid, int)
        assert rid >= 0x2000

    def test_process_token_rights_raises_oserror_for_bad_pid(self):
        with pytest.raises(OSError):
            same_account.process_token_rights(0x7FFFFFF0)

    @pytest.mark.parametrize(
        "rights",
        [(True, False, 0x2000), (False, True, 0x2000), (False, False, 0x1000), (True, True, 0x1000)],
        ids=["restricted", "app-container", "low-integrity", "all-three"],
    )
    def test_weak_token_is_refused_with_pid(self, child_connection, monkeypatch, rights):
        monkeypatch.setattr(same_account, "process_token_rights", lambda pid: rights)
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (False, child_connection["child_pid"])

    def test_token_rights_error_is_refused_with_pid(self, child_connection, monkeypatch):
        def boom(pid):
            raise OSError("denied")

        monkeypatch.setattr(same_account, "process_token_rights", boom)
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (False, child_connection["child_pid"])

    @pytest.mark.parametrize("rid", [0x2000, 0x3000], ids=["medium", "high-elevated"])
    def test_same_sid_medium_or_high_is_allowed(self, child_connection, monkeypatch, rid):
        monkeypatch.setattr(same_account, "process_token_rights", lambda pid: (False, False, rid))
        result = same_account.is_same_account(child_connection["client"], child_connection["server"])
        assert result == (True, child_connection["child_pid"])


# ---- middleware, over a real uvicorn server ----------------------------------------------------


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Served:
    def __init__(self, middleware_factory):
        import uvicorn
        from starlette.applications import Starlette
        from starlette.responses import PlainTextResponse
        from starlette.routing import Route

        self.calls = []
        self.events = []
        events = self.events
        calls = self.calls

        async def hello(request):
            calls.append((request.method, request.url.path))
            await request.body()
            return PlainTextResponse("hello from app")

        from contextlib import asynccontextmanager

        @asynccontextmanager
        async def lifespan(app):
            events.append("startup")
            yield
            events.append("shutdown")

        app = Starlette(routes=[Route("/hello", hello, methods=["GET", "POST"])], lifespan=lifespan)
        self.port = _free_port()
        config = uvicorn.Config(
            middleware_factory(app), host="127.0.0.1", port=self.port, log_config=None, lifespan="on"
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self):
        self.thread.start()
        deadline = time.time() + 20
        while not self.server.started and time.time() < deadline:
            time.sleep(0.05)
        assert self.server.started

    def stop(self):
        self.server.should_exit = True
        self.thread.join(timeout=20)

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            headers = {"Content-Type": "text/plain"} if body is not None else {}
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.getheader("Content-Type"), resp.read()
        finally:
            conn.close()


@pytest.fixture
def served():
    started = []

    def make(factory):
        s = _Served(factory)
        s.start()
        started.append(s)
        return s

    yield make
    for s in started:
        s.stop()


def _deny(pid=4242):
    return lambda client, server: (False, pid)


@windows_only
class TestMiddlewareAllows:
    def test_real_check_lets_this_process_through(self, served):
        s = served(lambda app: same_account.SameAccountMiddleware(app))
        assert s.request("GET", "/hello")[0] == 200
        status, _, body = s.request("POST", "/hello", body=b"payload")
        assert status == 200
        assert body == b"hello from app"
        assert len(s.calls) == 2

    def test_lifespan_reaches_the_app(self, served):
        s = served(lambda app: same_account.SameAccountMiddleware(app))
        assert s.events == ["startup"]
        s.stop()
        assert s.events == ["startup", "shutdown"]


class TestMiddlewareRefuses:
    @pytest.mark.parametrize(
        ("method", "path", "body"),
        [("GET", "/hello", None), ("GET", "/no-such-path", None), ("POST", "/hello", b"secret-body-text")],
        ids=["existing-route", "unknown-path", "post-with-body"],
    )
    def test_refusal_is_403_forbidden_and_app_untouched(self, served, tmp_path, method, path, body):
        log = tmp_path / "refusals.log"
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=str(log), check=_deny()))
        status, content_type, content = s.request(method, path, body=body)
        assert status == 403
        assert content_type.startswith("text/plain")
        assert content == b"Forbidden"
        assert s.calls == []
        lines = log.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert re.match(REFUSAL_LINE % "4242", lines[0])
        assert "secret-body-text" not in log.read_text(encoding="utf-8")
        assert path not in lines[0]

    def test_one_line_per_refusal(self, served, tmp_path):
        log = tmp_path / "refusals.log"
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=str(log), check=_deny()))
        for _ in range(3):
            s.request("GET", "/hello")
        assert len(log.read_text(encoding="utf-8").splitlines()) == 3

    def test_unknown_pid_is_logged_as_unknown(self, served, tmp_path):
        log = tmp_path / "refusals.log"
        s = served(
            lambda app: same_account.SameAccountMiddleware(
                app, log_path=str(log), check=lambda client, server: (False, None)
            )
        )
        assert s.request("GET", "/hello")[0] == 403
        lines = log.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert re.match(REFUSAL_LINE % "unknown", lines[0])

    def test_without_log_path_the_logger_gets_a_warning(self, served, caplog):
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=None, check=_deny()))
        with caplog.at_level("WARNING", logger="same_account"):
            assert s.request("GET", "/hello")[0] == 403
        records = [r for r in caplog.records if r.name == "same_account"]
        assert len(records) == 1
        assert records[0].levelname == "WARNING"
        assert records[0].getMessage() == "same-account: refused pid=4242"

    def test_unwritable_log_path_falls_back_to_the_logger(self, served, tmp_path, caplog):
        bad = tmp_path / "no-such-dir" / "refusals.log"
        s = served(lambda app: same_account.SameAccountMiddleware(app, log_path=str(bad), check=_deny()))
        with caplog.at_level("WARNING", logger="same_account"):
            assert s.request("GET", "/hello")[0] == 403
        assert [r.getMessage() for r in caplog.records if r.name == "same_account"] == [
            "same-account: refused pid=4242"
        ]

    def test_check_is_looked_up_at_call_time(self, served, monkeypatch):
        s = served(lambda app: same_account.SameAccountMiddleware(app))
        monkeypatch.setattr(same_account, "is_same_account", lambda client, server: (False, 7))
        assert s.request("GET", "/hello")[0] == 403
        assert s.calls == []
        monkeypatch.setattr(same_account, "is_same_account", lambda client, server: (True, 7))
        assert s.request("GET", "/hello")[0] == 200
        assert len(s.calls) == 1

    def test_check_receives_the_connection_ends(self, served):
        seen = []

        def check(client, server):
            seen.append((client, server))
            return True, 1

        s = served(lambda app: same_account.SameAccountMiddleware(app, check=check))
        assert s.request("GET", "/hello")[0] == 200
        (client, server), = seen
        assert server[0] == "127.0.0.1" and server[1] == s.port
        assert client[0] == "127.0.0.1" and client[1] != s.port
